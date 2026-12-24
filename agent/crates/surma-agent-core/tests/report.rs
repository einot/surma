//! The binary's pure decisions (ADR 0004 D6 steps 1-2, D10 Logging and Lines,
//! A46; ADR 0005 "Behaviour per call"): `poll_timeout`, `answer_priority`,
//! `Answer`'s `Display` and `NoticeLog`.

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use surma_agent_core::{
    Answer, Notice, NoticeLog, Phase, ServiceStatus, answer_priority, poll_timeout,
};
use surma_ipc::{Operation, StartupReason};
use surma_nft::Millis;

// ---------------------------------------------------------------------------
// poll_timeout (D6 steps 1-2)
// ---------------------------------------------------------------------------

fn timeout(helper: u64, client: Option<u64>, now: u64) -> Millis {
    poll_timeout(Millis(helper), client.map(Millis), Millis(now))
}

#[test]
fn poll_timeout_is_the_time_to_the_earlier_wake() {
    assert_eq!(timeout(1_500, Some(1_200), 1_000), Millis(200));
    assert_eq!(timeout(1_200, Some(1_500), 1_000), Millis(200));
    assert_eq!(timeout(1_300, None, 1_000), Millis(300));
}

#[test]
fn poll_timeout_is_zero_when_a_wake_has_passed() {
    assert_eq!(timeout(900, Some(5_000), 1_000), Millis(0));
    assert_eq!(timeout(5_000, Some(0), 1_000), Millis(0));
    assert_eq!(timeout(1_000, None, 1_000), Millis(0));
}

#[test]
fn poll_timeout_is_not_zero_while_both_wakes_are_ahead() {
    assert_eq!(timeout(u64::MAX, Some(u64::MAX), 0), Millis(u64::MAX));
    assert_eq!(timeout(1_001, Some(1_001), 1_000), Millis(1));
}

// ---------------------------------------------------------------------------
// answer_priority (D10's table)
// ---------------------------------------------------------------------------

#[test]
fn answer_priority_follows_the_d10_table() {
    use Operation::{Hello, Ping, StartupComplete, SyncBegin, SyncCommit};

    let invalid = Phase::StartupComplete(StartupReason::RulesetInvalid);
    let none = Phase::StartupComplete(StartupReason::NoRuleset);
    // (phase, operation, status, reason, detail, priority)
    let rows = [
        (Phase::Restore, SyncCommit, 0, 0, 0, 6),
        (Phase::Reload, SyncCommit, 0, 0, 0, 6),
        (Phase::Restore, SyncBegin, 10, 4, 0, 3),
        (Phase::Restore, SyncCommit, 12, 0, 22, 3),
        (Phase::Reload, SyncBegin, 10, 5, 0, 4),
        (Phase::Reload, SyncCommit, 12, 0, 22, 4),
        (invalid, StartupComplete, 0, 0, 0, 3),
        (none, StartupComplete, 0, 0, 0, 4),
        (none, StartupComplete, 7, 0, 0, 4),
        (invalid, StartupComplete, 7, 0, 0, 4),
        (Phase::Hello, Hello, 2, 0, 0, 3),
        (Phase::Steady, Ping, 7, 0, 0, 3),
        (Phase::Restore, SyncBegin, 7, 0, 0, 3),
        (Phase::Reload, SyncBegin, 7, 0, 0, 3),
    ];
    for (phase, operation, status, reason, detail, want) in rows {
        let answer = ans(phase, operation, status, reason, detail);
        assert_eq!(
            answer_priority(&answer),
            want,
            "{phase:?} {operation:?} status {status} reason {reason} detail {detail}"
        );
    }
}

// ---------------------------------------------------------------------------
// Answer's Display (D10 Lines)
// ---------------------------------------------------------------------------

#[test]
fn answer_display_is_the_pinned_text() {
    // Every phase name, with one operation.
    let phases = [
        (Phase::Hello, "hello"),
        (Phase::Status, "status"),
        (Phase::Restore, "restore"),
        (Phase::Reload, "reload"),
        (
            Phase::StartupComplete(StartupReason::NoRuleset),
            "startup_complete:no_ruleset",
        ),
        (
            Phase::StartupComplete(StartupReason::RulesetInvalid),
            "startup_complete:ruleset_invalid",
        ),
        (Phase::Steady, "steady"),
    ];
    for (phase, name) in phases {
        let answer = ans(phase, Operation::Hello, 0, 0, 0);
        let want = format!("phase={name} operation=HELLO status=0 reason=0 detail=0");
        assert_eq!(answer.to_string(), want);
    }

    // Every operation name, with one phase.
    let operations = [
        (Operation::Hello, "HELLO"),
        (Operation::Ping, "PING"),
        (Operation::GetStatus, "GET_STATUS"),
        (Operation::SyncBegin, "SYNC_BEGIN"),
        (Operation::SyncSet, "SYNC_SET"),
        (Operation::SyncElement, "SYNC_ELEMENT"),
        (Operation::SyncRule, "SYNC_RULE"),
        (Operation::SyncCommit, "SYNC_COMMIT"),
        (Operation::SyncAbort, "SYNC_ABORT"),
        (Operation::StartupComplete, "STARTUP_COMPLETE"),
        (Operation::FailsafeEnter, "FAILSAFE_ENTER"),
        (Operation::FailsafeLeave, "FAILSAFE_LEAVE"),
    ];
    for (operation, name) in operations {
        let answer = ans(Phase::Restore, operation, 10, 4, 7);
        let want = format!("phase=restore operation={name} status=10 reason=4 detail=7");
        assert_eq!(answer.to_string(), want);
    }

    // The numbers are decimal, and detail is 16 bits.
    let answer = ans(Phase::Reload, Operation::SyncCommit, 12, 255, 65_535);
    let want = "phase=reload operation=SYNC_COMMIT status=12 reason=255 detail=65535";
    assert_eq!(answer.to_string(), want);
}

// ---------------------------------------------------------------------------
// NoticeLog (D10 failed notices)
// ---------------------------------------------------------------------------

#[test]
fn notice_log_reports_ready_eagain_once() {
    let mut log = NoticeLog::new();
    assert_eq!(log.priority(Notice::Ready, 11), Some(4));
    for _ in 0..3 {
        assert_eq!(log.priority(Notice::Ready, 11), None);
    }
}

/// One kind of notice that is logged once per run of failures, as two notices
/// of that kind that differ in their value or text where the kind has one.
fn repeating_kinds() -> [(Notice, Notice); 3] {
    [
        (
            Notice::ExtendStart(Millis(75_000)),
            Notice::ExtendStart(Millis(74_900)),
        ),
        (Notice::Watchdog, Notice::Watchdog),
        (
            Notice::Status(ServiceStatus::Unprotected),
            Notice::Status(ServiceStatus::AgentConnected),
        ),
    ]
}

#[test]
fn notice_log_reports_the_first_failure_of_a_kind_until_it_is_sent() {
    for (first, other) in repeating_kinds() {
        let mut log = NoticeLog::new();
        assert_eq!(log.priority(first, 11), Some(4), "{first:?}");
        assert_eq!(log.priority(first, 11), None, "{first:?}");
        assert_eq!(log.priority(first, 111), None, "{first:?}");
        assert_eq!(log.priority(other, 11), None, "{other:?}");
        assert_eq!(log.priority(other, 111), None, "{other:?}");

        log.sent(other);
        assert_eq!(log.priority(first, 111), Some(4), "{first:?}");
        assert_eq!(log.priority(first, 11), None, "{first:?}");

        // A failure of this kind does not use up the once-only READY line.
        assert_eq!(log.priority(Notice::Ready, 11), Some(4), "{first:?}");
    }
}

#[test]
fn notice_log_counts_the_kinds_apart() {
    let kinds = repeating_kinds();
    for (i, (kind, _)) in kinds.iter().enumerate() {
        let mut log = NoticeLog::new();
        for (each, _) in kinds {
            assert_eq!(log.priority(each, 11), Some(4), "{each:?}");
        }
        // `sent` of one kind brings back the line of that kind only.
        log.sent(*kind);
        for (j, (each, _)) in kinds.iter().enumerate() {
            let want = if i == j { Some(4) } else { None };
            assert_eq!(log.priority(*each, 11), want, "{kind:?} then {each:?}");
        }
        // `sent(Ready)` changes nothing.
        log.sent(Notice::Ready);
        for (each, _) in kinds {
            assert_eq!(log.priority(each, 11), None, "{each:?}");
        }
    }
}

#[test]
fn notice_log_keeps_the_ready_line_once_after_ready_is_sent() {
    let mut log = NoticeLog::new();
    assert_eq!(log.priority(Notice::Ready, 11), Some(4));
    log.sent(Notice::Ready);
    assert_eq!(log.priority(Notice::Ready, 11), None);
    assert_eq!(log.priority(Notice::Ready, 111), Some(3));
}

#[test]
fn notice_log_reports_every_other_ready_failure_as_an_error() {
    let mut log = NoticeLog::new();
    assert_eq!(log.priority(Notice::Ready, 111), Some(3));
    assert_eq!(log.priority(Notice::Ready, 111), Some(3));
    // An error of another kind does not use up the once-only EAGAIN line, and
    // the EAGAIN line is still given only once.
    assert_eq!(log.priority(Notice::Ready, 11), Some(4));
    assert_eq!(log.priority(Notice::Ready, 11), None);
    assert_eq!(log.priority(Notice::Ready, 111), Some(3));
}
