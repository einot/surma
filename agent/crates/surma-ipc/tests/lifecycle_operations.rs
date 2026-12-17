//! STARTUP_COMPLETE, FAILSAFE_ENTER / FAILSAFE_LEAVE, GET_STATUS and
//! APPLY_FAILED: spec §19 ("Startup and failsafe", "Status", "Order of
//! checks"), §17 (ResponseStatus: `detail` is the errno for APPLY_FAILED),
//! §23 (state check, "FAILSAFE_*: the state column is checked first, then
//! configuration, then the conditions") and §42 (the reload ends the failsafe);
//! ADR 0001 assumptions 23, 24, 38 and 41 (the `Backend` failsafe contract:
//! `table()` follows every accepted `commit`, `failsafe_enter` and
//! `failsafe_leave`, which the `Mock` of `common.rs` models).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use surma_ipc::{StartupReason, State, Status, StatusCode};

// ---------------------------------------------------------------------------
// H. STARTUP_COMPLETE
// ---------------------------------------------------------------------------

fn startup(rig: &mut Rig, reason: u8) -> Reply {
    rig.op(OP_STARTUP_COMPLETE, &[reason])
}

fn assert_startup_ok(r: &Reply) {
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    r.expect(0xa0, SESSION, r.request_id(), ST_OK, 0, 0);
    assert_eq!(r.raw.len(), 34);
}

fn assert_startup_bad_state(r: &Reply) {
    assert_eq!(r.status, StatusCode::BadState, "{r:?}");
    r.expect(0xa0, SESSION, r.request_id(), ST_BAD_STATE, 0, 0);
}

#[test]
fn startup_complete_is_ok_when_the_table_is_absent_or_schema_outdated() {
    let mut rig = Rig::idle();
    rig.b.set_absent();
    let r = startup(&mut rig, 1);
    assert_startup_ok(&r);
    assert_eq!(rig.b.startups, vec![StartupReason::NoRuleset]);
    assert_eq!(rig.m.state(), State::Idle);

    let mut rig = Rig::idle();
    rig.b.set_outdated(42, e7_digest());
    let r = startup(&mut rig, 2);
    assert_startup_ok(&r);
    assert_eq!(rig.b.startups, vec![StartupReason::RulesetInvalid]);
}

#[test]
fn startup_complete_is_bad_state_when_the_table_is_present() {
    let mut rig = Rig::idle();
    rig.b.set_present(1, e7_digest());
    let r = startup(&mut rig, 1);
    assert_startup_bad_state(&r);
    assert!(rig.b.startups.is_empty());
    assert!(r.heartbeat);
    // Whatever the marker says.
    for g in [0u64, 42, u64::MAX] {
        rig.b.set_present(g, [0; 32]);
        assert_startup_bad_state(&startup(&mut rig, 2));
    }
    assert!(rig.b.startups.is_empty());
}

#[test]
fn a_rejected_startup_complete_does_not_count_as_the_one_accepted() {
    // Rejected because the table is present; accepted once it is absent.
    let mut rig = Rig::idle();
    rig.b.set_present(1, e7_digest());
    assert_startup_bad_state(&startup(&mut rig, 1));
    rig.b.set_absent();
    assert_startup_ok(&startup(&mut rig, 1));
    assert_eq!(rig.b.startups.len(), 1);
}

#[test]
fn only_one_startup_complete_is_accepted() {
    let mut rig = Rig::idle();
    assert_startup_ok(&startup(&mut rig, 1));
    assert_startup_bad_state(&startup(&mut rig, 1));
    assert_startup_bad_state(&startup(&mut rig, 2));
    assert_eq!(rig.b.startups, vec![StartupReason::NoRuleset]);
    // Also when the table is still absent and for the other reason.
    let mut rig = Rig::idle();
    assert_startup_ok(&startup(&mut rig, 2));
    assert_startup_bad_state(&startup(&mut rig, 2));
    assert_eq!(rig.b.startups, vec![StartupReason::RulesetInvalid]);
}

#[test]
fn startup_complete_is_bad_state_once_a_commit_has_succeeded() {
    let mut rig = Rig::with_minimal_committed();
    // The table view is absent (default) and still no STARTUP_COMPLETE was
    // accepted: the commit alone forbids it.
    rig.b.set_absent();
    assert_startup_bad_state(&startup(&mut rig, 1));
    rig.b.set_outdated(10, [0; 32]);
    assert_startup_bad_state(&startup(&mut rig, 1));
    assert!(rig.b.startups.is_empty());
}

#[test]
fn startup_complete_is_still_allowed_after_bad_payload_bad_length_or_apply_failed() {
    // After BAD_PAYLOAD (X14).
    let mut rig = Rig::idle();
    let r = startup(&mut rig, 3);
    assert_eq!(r.status, StatusCode::BadPayload);
    assert_startup_ok(&startup(&mut rig, 1));

    // After BAD_LENGTH.
    let mut rig = Rig::idle();
    let r = rig.op(OP_STARTUP_COMPLETE, &[1, 1]);
    assert_eq!(r.status, StatusCode::BadLength);
    assert_startup_ok(&startup(&mut rig, 1));

    // After an APPLY_FAILED commit: nothing is committed.
    let mut rig = Rig::idle();
    rig.b.commit_errno = Some(105);
    let r = rig.full(min_bytes(), min_sig());
    assert_eq!(r.status, StatusCode::ApplyFailed);
    assert_startup_ok(&startup(&mut rig, 2));
    assert_eq!(rig.b.startups, vec![StartupReason::RulesetInvalid]);

    // After other rejected commits.
    let mut rig = Rig::idle();
    let mut sig = min_sig().to_vec();
    sig[0] ^= 1;
    let r = rig.full(min_bytes(), &sig);
    assert_eq!(r.status, StatusCode::Rejected);
    assert_startup_ok(&startup(&mut rig, 1));
}

#[test]
fn startup_reasons_0_3_and_255_are_bad_payload_reason_3() {
    for reason in [0u8, 3, 4, 127, 255] {
        let mut rig = Rig::idle();
        let r = startup(&mut rig, reason);
        r.expect(0xa0, SESSION, r.request_id(), ST_BAD_PAYLOAD, 3, 0);
        assert!(r.heartbeat);
        assert!(rig.b.startups.is_empty(), "reason {reason}");
        assert_eq!(rig.m.state(), State::Idle);
    }
}

#[test]
fn startup_payload_of_0_or_2_bytes_is_bad_length() {
    for payload in [Vec::new(), vec![1u8, 0], vec![1u8, 1, 1]] {
        let mut rig = Rig::idle();
        let r = rig.op(OP_STARTUP_COMPLETE, &payload);
        r.expect(0xa0, SESSION, r.request_id(), ST_BAD_LENGTH, 0, 0);
        assert!(rig.b.startups.is_empty());
    }
}

#[test]
fn startup_complete_is_called_once_with_the_reason_and_never_on_a_rejection() {
    for (byte, reason) in [
        (1u8, StartupReason::NoRuleset),
        (2u8, StartupReason::RulesetInvalid),
    ] {
        let mut rig = Rig::idle();
        // Rejections first: none of them calls the backend.
        let _ = rig.op(OP_STARTUP_COMPLETE, &[]);
        let _ = startup(&mut rig, 0);
        let _ = startup(&mut rig, 9);
        assert!(rig.b.startups.is_empty());
        let r = startup(&mut rig, byte);
        assert_startup_ok(&r);
        assert_eq!(rig.b.startups, vec![reason]);
        // Rejected again: still exactly one call.
        let _ = startup(&mut rig, byte);
        assert_eq!(rig.b.startups, vec![reason]);
    }
}

#[test]
fn startup_complete_in_no_session_and_in_staging_is_bad_state() {
    let mut rig = Rig::new();
    let r = rig.send(&msg(OP_STARTUP_COMPLETE, ZERO16, 1, &[1]));
    r.expect(0xa0, ZERO16, 1, ST_BAD_STATE, 0, 0);

    let mut rig = Rig::idle();
    assert!(rig.begin(min_hdr()).is_ok());
    let r = startup(&mut rig, 1);
    assert_eq!(r.status, StatusCode::BadState);
    assert_eq!(rig.m.state(), State::Idle);
    assert!(rig.b.startups.is_empty());
}

// ---------------------------------------------------------------------------
// I. Failsafe
// ---------------------------------------------------------------------------

#[test]
fn without_a_failsafe_policy_enter_and_leave_are_unsupported_in_idle() {
    let mut rig = Rig::idle();
    let r = rig.op(OP_FAILSAFE_ENTER, &[]);
    r.expect(0xa1, SESSION, r.request_id(), ST_UNSUPPORTED, 0, 0);
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    r.expect(0xa2, SESSION, r.request_id(), ST_UNSUPPORTED, 0, 0);
    assert_eq!(rig.b.enters, 0);
    assert!(rig.b.leaves.is_empty());
    assert_eq!(rig.m.state(), State::Idle);

    // Configuration is checked before the conditions of LEAVE.
    let mut rig = Rig::with_minimal_committed();
    rig.b.failsafe_active = true;
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    assert_eq!(r.status, StatusCode::Unsupported);
    assert!(rig.b.leaves.is_empty());
}

#[test]
fn without_a_failsafe_policy_enter_and_leave_are_bad_state_in_staging_and_no_session() {
    for op in [OP_FAILSAFE_ENTER, OP_FAILSAFE_LEAVE] {
        let mut rig = Rig::idle();
        assert!(rig.begin(min_hdr()).is_ok());
        let r = rig.op(op, &[]);
        r.expect(op | 0x80, SESSION, r.request_id(), ST_BAD_STATE, 0, 0);
        assert_eq!(rig.m.state(), State::Idle);

        let mut rig = Rig::new();
        let r = rig.send(&msg(op, ZERO16, 1, &[]));
        r.expect(op | 0x80, ZERO16, 1, ST_BAD_STATE, 0, 0);
    }
}

#[test]
fn with_a_failsafe_policy_enter_and_leave_are_bad_state_in_staging_and_no_session() {
    for op in [OP_FAILSAFE_ENTER, OP_FAILSAFE_LEAVE] {
        let mut rig = Rig::idle_with(config_failsafe());
        assert!(rig.begin(min_hdr()).is_ok());
        let r = rig.op(op, &[]);
        assert_eq!(r.status, StatusCode::BadState);
        assert_eq!(rig.m.state(), State::Idle);
        assert_eq!(rig.b.enters, 0);

        let mut rig = Rig::with(config_failsafe());
        let r = rig.send(&msg(op, ZERO16, 1, &[]));
        assert_eq!(r.status, StatusCode::BadState);
    }
}

#[test]
fn failsafe_enter_is_ok_calls_the_backend_and_is_idempotent() {
    let mut rig = Rig::idle_with(config_failsafe());
    let r = rig.op(OP_FAILSAFE_ENTER, &[]);
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_FAILSAFE_ENTER, r.request_id())));
    assert_eq!(rig.b.enters, 1);
    assert_eq!(rig.m.state(), State::Idle);
    // The accepted batch put the failsafe in force (Backend contract, ADR
    // 0001), so the view now shows it active.
    assert!(rig.b.failsafe_active);
    // A second ENTER is also OK, even though the view shows the failsafe
    // active; the policy is applied again (§19).
    let r = rig.op(OP_FAILSAFE_ENTER, &[]);
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(rig.b.enters, 2);
    assert!(r.heartbeat);
}

#[test]
fn failsafe_enter_error_is_apply_failed_with_the_errno() {
    let mut rig = Rig::idle_with(config_failsafe());
    rig.b.enter_errno = Some(1);
    let r = rig.op(OP_FAILSAFE_ENTER, &[]);
    r.expect(0xa1, SESSION, r.request_id(), ST_APPLY_FAILED, 0, 1);
    assert_eq!(hx(&r.raw[30..34]), "0c000100");
    assert_eq!(rig.b.enters, 1);
    assert_eq!(rig.m.state(), State::Idle);
    // Nothing changed (Backend contract: an `Err` leaves the view as it was),
    // so the failsafe is still inactive, and a retry may succeed.
    assert!(!rig.b.failsafe_active);
    rig.b.enter_errno = None;
    assert!(rig.op(OP_FAILSAFE_ENTER, &[]).is_ok());
    assert!(rig.b.failsafe_active);
}

#[test]
fn failsafe_leave_needs_the_failsafe_active() {
    // A ruleset is committed but the failsafe is not active.
    let mut rig = Rig::idle_with(config_failsafe());
    assert!(rig.full(min_bytes(), min_sig()).is_ok());
    // The successful commit left the failsafe inactive (Backend contract).
    assert!(!rig.b.failsafe_active);
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    r.expect(0xa2, SESSION, r.request_id(), ST_BAD_STATE, 0, 0);
    assert!(rig.b.leaves.is_empty());
    assert!(r.heartbeat);

    // Nothing committed and the failsafe not active.
    let mut rig = Rig::idle_with(config_failsafe());
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    assert_eq!(r.status, StatusCode::BadState);
    assert!(rig.b.leaves.is_empty());
}

#[test]
fn failsafe_leave_needs_a_committed_ruleset_in_memory() {
    let mut rig = Rig::idle_with(config_failsafe());
    rig.b.failsafe_active = true;
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    r.expect(0xa2, SESSION, r.request_id(), ST_BAD_STATE, 0, 0);
    assert!(rig.b.leaves.is_empty());
    // Also with the table present (e.g. after a restart, nothing reloaded).
    rig.b.set_present(42, e7_digest());
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    assert_eq!(r.status, StatusCode::BadState);
    assert!(rig.b.leaves.is_empty());
}

#[test]
fn failsafe_leave_with_the_failsafe_active_and_a_committed_ruleset_is_ok() {
    let mut rig = Rig::idle_with(config_failsafe());
    assert!(rig.full(min_bytes(), min_sig()).is_ok());
    rig.b.set_present(42, e7_digest());
    rig.b.failsafe_active = true;
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_FAILSAFE_LEAVE, r.request_id())));
    assert_eq!(rig.b.leaves.len(), 1, "failsafe_leave called once");
    assert_eq!(rig.b.leaves[0], snap_of_vector(vector("minimal")));
    assert_eq!(rig.m.state(), State::Idle);
    // The accepted batch ended the failsafe (Backend contract, ADR 0001).
    assert!(!rig.b.failsafe_active);
    // It does not change the committed ruleset.
    assert_eq!(
        rig.committed_snap(),
        Some(snap_of_vector(vector("minimal")))
    );
}

#[test]
fn failsafe_leave_error_is_apply_failed() {
    for errno in [1u16, 7, 105, 65535] {
        let mut rig = Rig::idle_with(config_failsafe());
        assert!(rig.full(min_bytes(), min_sig()).is_ok());
        rig.b.failsafe_active = true;
        rig.b.leave_errno = Some(errno);
        let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
        r.expect(0xa2, SESSION, r.request_id(), ST_APPLY_FAILED, 0, errno);
        assert_eq!(rig.b.leaves.len(), 1);
        assert_eq!(rig.m.state(), State::Idle);
        // An `Err` leaves the view as it was: the failsafe is still active.
        assert!(rig.b.failsafe_active, "errno {errno}");
        assert_eq!(
            rig.committed_snap(),
            Some(snap_of_vector(vector("minimal")))
        );
    }
}

#[test]
fn failsafe_operations_with_a_payload_are_bad_length() {
    let mut rig = Rig::idle_with(config_failsafe());
    let r = rig.op(OP_FAILSAFE_ENTER, &[0]);
    r.expect(0xa1, SESSION, r.request_id(), ST_BAD_LENGTH, 0, 0);
    assert_eq!(rig.b.enters, 0);
    // LEAVE's conditions hold, and the payload is still wrong.
    let mut rig = Rig::idle_with(config_failsafe());
    assert!(rig.full(min_bytes(), min_sig()).is_ok());
    rig.b.failsafe_active = true;
    let r = rig.op(OP_FAILSAFE_LEAVE, &[0]);
    r.expect(0xa2, SESSION, r.request_id(), ST_BAD_LENGTH, 0, 0);
    assert!(rig.b.leaves.is_empty());
}

#[test]
fn the_reload_ends_the_failsafe_so_leave_is_bad_state_until_enter_then_ok() {
    // §19 "Startup and failsafe": a successful SYNC_COMMIT, including the
    // reload of case d, ends the failsafe, and the view follows every batch
    // the kernel accepted (ADR 0001, `Backend` contract; assumptions 38, 41).
    let mut rig = Rig::with(config_failsafe());
    rig.b.set_present(42, e7_digest());
    rig.b.failsafe_active = true;

    let r = rig.send(&e_request(1));
    assert_eq!(hx(&r.raw), hx(&e_response(1)));

    // Nothing committed: FAILSAFE_LEAVE is BAD_STATE.
    let r = rig.send(&rq(OP_FAILSAFE_LEAVE, 2, &[]));
    r.expect(0xa2, SESSION, 2, ST_BAD_STATE, 0, 0);
    assert!(rig.b.leaves.is_empty());
    assert!(rig.b.failsafe_active);

    // The reload (E3-E7). The fake reports the failsafe active until the
    // batch is accepted, and inactive afterwards.
    for n in 3..=7usize {
        let r = rig.send(&e_request(n));
        assert_eq!(hx(&r.raw), hx(&e_response(n)), "E{n}");
    }
    assert!(
        !rig.b.failsafe_active,
        "the accepted reload ended the failsafe"
    );
    assert_eq!(rig.b.commits.len(), 1);

    // The failsafe is no longer active, so FAILSAFE_LEAVE is BAD_STATE, with
    // no call to the backend: byte for byte the response of X12's shape.
    let r = rig.send(&rq(OP_FAILSAFE_LEAVE, 8, &[]));
    assert_eq!(
        hx(&r.raw),
        hx(&sp("01 a2 0000 S 0800000000000000 0400 07 00 0000"))
    );
    assert_eq!(r.status, StatusCode::BadState);
    assert!(rig.b.leaves.is_empty(), "no failsafe_leave call");

    // FAILSAFE_ENTER puts the failsafe back in force.
    let r = rig.send(&rq(OP_FAILSAFE_ENTER, 9, &[]));
    assert_eq!(
        hx(&r.raw),
        hx(&sp("01 a1 0000 S 0900000000000000 0400 00 00 0000"))
    );
    assert_eq!(rig.b.enters, 1);
    assert!(rig.b.failsafe_active);

    // Now FAILSAFE_LEAVE is OK and receives the reloaded ruleset.
    let r = rig.send(&rq(OP_FAILSAFE_LEAVE, 10, &[]));
    assert_eq!(
        hx(&r.raw),
        hx(&sp("01 a2 0000 S 0a00000000000000 0400 00 00 0000"))
    );
    assert_eq!(rig.b.leaves.len(), 1);
    assert_eq!(rig.b.leaves[0].generation, 42);
    assert_eq!(hx(&rig.b.leaves[0].digest), E7_DIGEST_HEX);
    assert_eq!(rig.b.leaves[0], snap_of_vector(vector("minimal")));
    assert!(
        !rig.b.failsafe_active,
        "the accepted leave ended the failsafe"
    );

    // After a successful reload STARTUP_COMPLETE is BAD_STATE.
    let r = rig.send(&rq(OP_STARTUP_COMPLETE, 11, &[1]));
    r.expect(0xa0, SESSION, 11, ST_BAD_STATE, 0, 0);
    assert!(rig.b.startups.is_empty());
}

/// `config_failsafe`, `minimal` committed (generation 42, table view absent)
/// and a successful FAILSAFE_ENTER, so the failsafe is in force.
fn failsafe_in_force() -> Rig {
    let mut rig = Rig::idle_with(config_failsafe());
    let r = rig.full(min_bytes(), min_sig());
    assert!(r.is_ok(), "commit of minimal: {r:?}");
    assert!(!rig.b.failsafe_active, "the commit left it inactive");
    let r = rig.op(OP_FAILSAFE_ENTER, &[]);
    assert!(r.is_ok(), "FAILSAFE_ENTER: {r:?}");
    assert!(rig.b.failsafe_active, "FAILSAFE_ENTER put it in force");
    rig
}

#[test]
fn a_failed_failsafe_leave_leaves_the_failsafe_active_so_leave_reaches_the_backend_again() {
    // §19: "If the kernel refuses either batch, the response is APPLY_FAILED
    // and nothing changed"; the view still shows the failsafe active.
    let minimal = snap_of_vector(vector("minimal"));
    let mut rig = failsafe_in_force();
    rig.b.leave_errno = Some(5);
    for attempt in 1..=2usize {
        let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
        r.expect(0xa2, SESSION, r.request_id(), ST_APPLY_FAILED, 0, 5);
        assert_eq!(
            rig.b.leaves.len(),
            attempt,
            "attempt {attempt}: backend reached"
        );
        assert_eq!(rig.b.leaves[attempt - 1], minimal, "attempt {attempt}");
        assert!(rig.b.failsafe_active, "attempt {attempt}: still active");
        assert_eq!(rig.m.state(), State::Idle);
    }

    // The kernel accepts the third attempt, which ends the failsafe.
    rig.b.leave_errno = None;
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_FAILSAFE_LEAVE, r.request_id())));
    assert_eq!(rig.b.leaves.len(), 3);
    assert!(!rig.b.failsafe_active);

    // With the failsafe inactive again, LEAVE is BAD_STATE and the backend is
    // not reached.
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    r.expect(0xa2, SESSION, r.request_id(), ST_BAD_STATE, 0, 0);
    assert_eq!(rig.b.leaves.len(), 3);
}

#[test]
fn a_commit_that_fails_to_apply_leaves_the_failsafe_active_and_leave_allowed() {
    // `audit_mode` (generation 43) can follow `minimal` (42); the kernel
    // refuses its batch, so nothing changed: the failsafe stays in force and
    // `minimal` stays committed (§19, ADR 0001 `Backend::commit`).
    let a = vector("audit_mode");
    assert_eq!(snap_of_vector(a).generation, 43);
    let minimal = snap_of_vector(vector("minimal"));
    let mut rig = failsafe_in_force();
    rig.b.commit_errno = Some(105);
    let r = rig.full(&a.ruleset, &a.signature);
    let id = r.request_id();
    r.expect(0x94, SESSION, id, ST_APPLY_FAILED, 0, 105);
    assert!(rig.b.failsafe_active, "the refused batch changed nothing");
    assert_eq!(rig.committed_snap().as_ref(), Some(&minimal));
    assert_eq!(rig.m.state(), State::Idle);

    // FAILSAFE_LEAVE is allowed and receives `minimal`, the ruleset still
    // committed.
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_FAILSAFE_LEAVE, r.request_id())));
    assert_eq!(rig.b.leaves.len(), 1);
    assert_eq!(rig.b.leaves[0], minimal);
    assert!(!rig.b.failsafe_active);
}

#[test]
fn a_successful_commit_after_failsafe_enter_ends_the_failsafe_so_leave_is_bad_state() {
    // §19: "A successful SYNC_COMMIT installs the new ruleset's layer chains
    // and so ends the failsafe." `audit_mode` has generation 43 > 42, so it
    // passes the generation rule after `minimal`.
    let a = vector("audit_mode");
    assert_eq!(snap_of_vector(a).generation, 43);
    let mut rig = failsafe_in_force();
    let r = rig.full(&a.ruleset, &a.signature);
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    assert!(!rig.b.failsafe_active, "the accepted commit ended it");
    assert_eq!(rig.committed_snap(), Some(snap_of_vector(a)));

    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    r.expect(0xa2, SESSION, r.request_id(), ST_BAD_STATE, 0, 0);
    assert!(rig.b.leaves.is_empty(), "no failsafe_leave call");

    // After another ENTER, LEAVE is allowed and receives the new ruleset.
    assert!(rig.op(OP_FAILSAFE_ENTER, &[]).is_ok());
    assert!(rig.b.failsafe_active);
    let r = rig.op(OP_FAILSAFE_LEAVE, &[]);
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(rig.b.leaves, vec![snap_of_vector(a)]);
    assert!(!rig.b.failsafe_active);
}

// ---------------------------------------------------------------------------
// J. GET_STATUS
// ---------------------------------------------------------------------------

fn status_response(st: Status) -> Reply {
    let mut rig = Rig::idle();
    rig.b.status = st;
    let r = rig.op(OP_GET_STATUS, &[]);
    assert_eq!(rig.b.status_calls, 1, "status() called exactly once");
    r
}

/// Checks every field at its §19 offset in the 81-byte body.
fn check_status(r: &Reply, s: &Status) {
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(r.raw.len(), 115, "length 115");
    assert_eq!(r.payload_len(), 85, "payload_len 85");
    assert_eq!(r.op(), 0x83);
    assert_eq!(r.session(), SESSION);
    assert_eq!(&r.raw[30..34], &[0, 0, 0, 0]);
    let b = r.body();
    assert_eq!(b.len(), 81, "Status is 81 bytes");
    assert_eq!(&b[0..8], &s.active_generation.to_le_bytes(), "offset 0");
    assert_eq!(b[8], s.enforcement_mode, "offset 8");
    assert_eq!(b[9], s.table_state, "offset 9");
    assert_eq!(b[10], u8::from(s.protected), "offset 10");
    assert_eq!(b[11], u8::from(s.failsafe_active), "offset 11");
    assert_eq!(&b[12..16], &s.restore_count.to_le_bytes(), "offset 12");
    assert_eq!(b[16], u8::from(s.drift_detected), "offset 16");
    assert_eq!(
        &b[17..19],
        &s.foreign_base_chains.to_le_bytes(),
        "offset 17"
    );
    assert_eq!(&b[19..23], &s.kernel_generation.to_le_bytes(), "offset 19");
    assert_eq!(&b[23..55], &s.ruleset_digest, "offset 23");
    assert_eq!(&b[55..57], &s.helper_schema.to_le_bytes(), "offset 55");
    assert_eq!(&b[57..59], &s.format_version.to_le_bytes(), "offset 57");
    assert_eq!(&b[59..67], &s.supported_features.to_le_bytes(), "offset 59");
    assert_eq!(&b[67..69], &s.max_sets.to_le_bytes(), "offset 67");
    assert_eq!(&b[69..73], &s.max_set_elements.to_le_bytes(), "offset 69");
    assert_eq!(&b[73..77], &s.max_rules.to_le_bytes(), "offset 73");
    assert_eq!(&b[77..81], &s.max_icmp_types.to_le_bytes(), "offset 77");
}

#[test]
fn get_status_encodes_the_e8_values_at_the_spec_offsets() {
    let s = e8_status();
    let r = status_response(clone_status(&s));
    check_status(&r, &s);
    // The booleans of E8: protected, drift detected; failsafe inactive.
    assert_eq!(r.body()[10], 1);
    assert_eq!(r.body()[11], 0);
    assert_eq!(r.body()[16], 1);
}

#[test]
fn get_status_encodes_extreme_values() {
    let s = Status {
        active_generation: u64::MAX,
        enforcement_mode: 0xff,
        table_state: 0xff,
        protected: true,
        failsafe_active: true,
        restore_count: u32::MAX,
        drift_detected: true,
        foreign_base_chains: u16::MAX,
        kernel_generation: u32::MAX,
        ruleset_digest: [0xff; 32],
        helper_schema: u16::MAX,
        format_version: u16::MAX,
        supported_features: u64::MAX,
        max_sets: u16::MAX,
        max_set_elements: u32::MAX,
        max_rules: u32::MAX,
        max_icmp_types: u32::MAX,
    };
    let r = status_response(clone_status(&s));
    check_status(&r, &s);
    // Booleans encode as 1, not 0xff.
    assert_eq!(r.body()[10], 1);
    assert_eq!(r.body()[11], 1);
    assert_eq!(r.body()[16], 1);
}

#[test]
fn get_status_encodes_all_zero_values() {
    let s = Status {
        active_generation: 0,
        enforcement_mode: 0,
        table_state: 0,
        protected: false,
        failsafe_active: false,
        restore_count: 0,
        drift_detected: false,
        foreign_base_chains: 0,
        kernel_generation: 0,
        ruleset_digest: [0; 32],
        helper_schema: 0,
        format_version: 0,
        supported_features: 0,
        max_sets: 0,
        max_set_elements: 0,
        max_rules: 0,
        max_icmp_types: 0,
    };
    let r = status_response(clone_status(&s));
    check_status(&r, &s);
    assert!(r.body().iter().all(|b| *b == 0));
}

#[test]
fn get_status_encodes_distinct_values_so_that_no_two_fields_can_be_swapped() {
    let mut digest = [0u8; 32];
    for (i, x) in digest.iter_mut().enumerate() {
        *x = 0x90 + u8::try_from(i).unwrap();
    }
    let s = Status {
        active_generation: 0x0102_0304_0506_0708,
        enforcement_mode: 2,
        table_state: 3,
        protected: false,
        failsafe_active: true,
        restore_count: 0x0a0b_0c0d,
        drift_detected: false,
        foreign_base_chains: 0x1112,
        kernel_generation: 0x2122_2324,
        ruleset_digest: digest,
        helper_schema: 0x3132,
        format_version: 0x4142,
        supported_features: 0x5152_5354_5556_5758,
        max_sets: 0x6162,
        max_set_elements: 0x7172_7374,
        max_rules: 0x8182_8384,
        max_icmp_types: 0xb1b2_b3b4,
    };
    let r = status_response(clone_status(&s));
    check_status(&r, &s);
    // Spot checks written out, little-endian.
    assert_eq!(hx(&r.body()[0..8]), "0807060504030201");
    assert_eq!(hx(&r.body()[12..16]), "0d0c0b0a");
    assert_eq!(hx(&r.body()[73..77]), "84838281");
    assert_eq!(hx(&r.body()[77..81]), "b4b3b2b1");
}

/// Spec §19 and §24 E8: `max_icmp_types` is appended after the E8 fields, at
/// offset 77, and every earlier offset is unchanged.
#[test]
fn get_status_appends_max_icmp_types_after_the_e8_fields() {
    let s = Status {
        max_icmp_types: 0x0102_0304,
        ..e8_status()
    };
    let r = status_response(clone_status(&s));
    check_status(&r, &s);
    let body = r.body();
    assert_eq!(
        hx(&body[0..77]),
        hx(&e_response(8)[34..111]),
        "offsets 0..77 are those of E8"
    );
    assert_eq!(hx(&body[77..81]), "04030201");
}

#[test]
fn get_status_works_in_staging_and_reports_what_the_backend_says() {
    let mut rig = Rig::idle();
    assert!(rig.begin(min_hdr()).is_ok());
    let r = rig.op(OP_GET_STATUS, &[]);
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(rig.m.state(), State::Staging);
    // The Backend's Status changes between calls: each call is re-read.
    rig.b.status.restore_count = 9;
    let r = rig.op(OP_GET_STATUS, &[]);
    assert_eq!(&r.body()[12..16], &9u32.to_le_bytes());
    assert_eq!(rig.b.status_calls, 2);
}

// ---------------------------------------------------------------------------
// K. APPLY_FAILED
// ---------------------------------------------------------------------------

#[test]
fn apply_failed_detail_is_the_errno_little_endian() {
    for (errno, detail) in [(0u16, "0000"), (105, "6900"), (65535, "ffff"), (1, "0100")] {
        let mut rig = Rig::idle();
        rig.b.commit_errno = Some(errno);
        let r = rig.full(min_bytes(), min_sig());
        assert_eq!(r.status, StatusCode::ApplyFailed, "errno {errno}");
        assert_eq!(hx(&r.raw[30..34]), format!("0c00{detail}"), "errno {errno}");
        assert_eq!(r.op(), 0x94);
        assert_eq!(r.payload_len(), 4);
        assert_eq!(r.raw.len(), 34);
        assert_eq!(r.session(), SESSION);
        assert!(r.heartbeat);
        assert_eq!(rig.m.state(), State::Idle);
        assert!(rig.m.committed().is_none(), "nothing committed");
        assert_eq!(rig.b.commits.len(), 1, "commit called once");
    }
}

#[test]
fn a_failed_commit_leaves_the_previously_committed_ruleset_in_place() {
    // `audit_mode` is signed, decodes, is for the same host and has generation
    // 43 > 42, so it can follow `minimal`.
    let a = vector("audit_mode");
    assert_eq!(snap_of_vector(a).generation, 43);
    let minimal = snap_of_vector(vector("minimal"));

    let mut rig = Rig::with_minimal_committed();
    rig.b.commit_errno = Some(105);
    let r = rig.full(&a.ruleset, &a.signature);
    let id = r.request_id();
    r.expect(0x94, SESSION, id, ST_APPLY_FAILED, 0, 105);
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.committed_snap().as_ref(), Some(&minimal));
    assert_eq!(rig.b.commits.len(), 2, "the failed attempt was made");
    assert_eq!(rig.b.commits[1].generation, 43);

    // The staged ruleset was discarded: SYNC_SET is BAD_STATE.
    let r = rig.op(OP_SYNC_SET, min_set());
    assert_eq!(r.status, StatusCode::BadState);

    // A retry of the same ruleset succeeds once the kernel accepts, and then
    // replaces the committed one.
    rig.b.commit_errno = None;
    let r = rig.full(&a.ruleset, &a.signature);
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    assert_eq!(rig.committed_snap(), Some(snap_of_vector(a)));
    assert_eq!(rig.b.commits.len(), 3);
}

#[test]
fn a_failed_commit_does_not_advance_the_generation_rule() {
    // After a failed commit the generation rule still compares with the last
    // commit that succeeded (42), not with the failed attempt (43).
    let a = vector("audit_mode");
    let mut rig = Rig::with_minimal_committed();
    rig.b.commit_errno = Some(5);
    let r = rig.full(&a.ruleset, &a.signature);
    assert_eq!(r.status, StatusCode::ApplyFailed);
    rig.b.commit_errno = None;
    // 43 is still acceptable.
    let r = rig.full(&a.ruleset, &a.signature);
    assert_eq!(r.status, StatusCode::Ok);
}
