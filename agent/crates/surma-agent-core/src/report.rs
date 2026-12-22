//! The combined loop's decisions about time and logging, kept here so tests
//! reach them: the poll timeout, the level and text of an answer's line, and
//! the level of a failed notice (ADR 0004 D6, D7 Answers, D8, D10, A46).

use core::fmt;

use surma_ipc as ipc;
use surma_nft::Millis;

use crate::{Answer, Notice, Phase};

/// Status codes the answer levels name (spec §17).
const OK: u8 = ipc::StatusCode::Ok.code();
const BAD_STATE: u8 = ipc::StatusCode::BadState.code();
const REJECTED: u8 = ipc::StatusCode::Rejected.code();
const APPLY_FAILED: u8 = ipc::StatusCode::ApplyFailed.code();

/// `EAGAIN`: the notify socket's queue is full (ADR 0004 D8).
const EAGAIN: u16 = 11;

/// The sd-daemon(3) priorities of ADR 0004 D10.
const ERROR: u8 = 3;
const WARNING: u8 = 4;
const INFO: u8 = 6;

/// D6 steps 1-2: min(helper_wake, client_wake) - now, or Millis(0) if that is not later than now.
///
/// (ADR 0004 D6, A46.)
pub fn poll_timeout(helper_wake: Millis, client_wake: Option<Millis>, now: Millis) -> Millis {
    let wake = match client_wake {
        Some(at) => helper_wake.min(at),
        None => helper_wake,
    };
    Millis(wake.0.saturating_sub(now.0))
}

/// D10's answer table: the sd-daemon priority, 3, 4 or 6.
///
/// The first match wins (ADR 0004 D7 Answers, D10, A46). Any answer not in
/// the table ends the process with `ClientResponse`, so it is an error.
pub const fn answer_priority(answer: &Answer) -> u8 {
    use ipc::StartupReason::{NoRuleset, RulesetInvalid};
    let commit = matches!(answer.operation, ipc::Operation::SyncCommit);
    let startup = matches!(answer.operation, ipc::Operation::StartupComplete);
    match (answer.phase, answer.status) {
        (Phase::Restore | Phase::Reload, OK) if commit => INFO,
        (Phase::Restore, REJECTED | APPLY_FAILED) => ERROR,
        (Phase::Reload, REJECTED | APPLY_FAILED) => WARNING,
        (Phase::StartupComplete(RulesetInvalid), OK) if startup => ERROR,
        (Phase::StartupComplete(NoRuleset), OK) if startup => WARNING,
        (Phase::StartupComplete(_), BAD_STATE) if startup => WARNING,
        _ => ERROR,
    }
}

/// Writes `phase=<p> operation=<o> status=<n> reason=<n> detail=<n>`, the
/// numbers in decimal: fixed names and numbers only, never a payload
/// (ADR 0004 D7 Answers, D10, A46; spec §36).
impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "phase={} operation={} status={} reason={} detail={}",
            phase_name(self.phase),
            operation_name(self.operation),
            self.status,
            self.reason,
            self.detail,
        )
    }
}

/// The levels of failed notices; a `READY=1` refused with `EAGAIN` is
/// reported the first time only (ADR 0004 D8, D10, A46).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoticeLog {
    /// Whether a `READY=1` refused with `EAGAIN` was reported.
    ready_eagain_reported: bool,
}

impl NoticeLog {
    /// Nothing reported yet.
    pub const fn new() -> NoticeLog {
        NoticeLog {
            ready_eagain_reported: false,
        }
    }

    /// The priority of the `notify_failed` line, or `None` for no line:
    /// `WATCHDOG=1` at 4 every time; `READY=1` with `EAGAIN` at 4 the first
    /// time and never again; `READY=1` with any other errno at 3 every time
    /// (ADR 0004 D10, A46).
    pub fn priority(&mut self, notice: Notice, errno: u16) -> Option<u8> {
        match notice {
            Notice::Watchdog => Some(WARNING),
            Notice::Ready if errno == EAGAIN => {
                let first = !self.ready_eagain_reported;
                self.ready_eagain_reported = true;
                first.then_some(WARNING)
            }
            Notice::Ready => Some(ERROR),
        }
    }
}

impl Default for NoticeLog {
    fn default() -> NoticeLog {
        NoticeLog::new()
    }
}

/// The phase's name in an answer's line (ADR 0004 D10).
fn phase_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Hello => "hello",
        Phase::Status => "status",
        Phase::Restore => "restore",
        Phase::Reload => "reload",
        Phase::StartupComplete(ipc::StartupReason::NoRuleset) => "startup_complete:no_ruleset",
        Phase::StartupComplete(ipc::StartupReason::RulesetInvalid) => {
            "startup_complete:ruleset_invalid"
        }
        Phase::Steady => "steady",
    }
}

/// The §19 name of a request.
fn operation_name(operation: ipc::Operation) -> &'static str {
    match operation {
        ipc::Operation::Hello => "HELLO",
        ipc::Operation::Ping => "PING",
        ipc::Operation::GetStatus => "GET_STATUS",
        ipc::Operation::SyncBegin => "SYNC_BEGIN",
        ipc::Operation::SyncSet => "SYNC_SET",
        ipc::Operation::SyncElement => "SYNC_ELEMENT",
        ipc::Operation::SyncRule => "SYNC_RULE",
        ipc::Operation::SyncCommit => "SYNC_COMMIT",
        ipc::Operation::SyncAbort => "SYNC_ABORT",
        ipc::Operation::StartupComplete => "STARTUP_COMPLETE",
        ipc::Operation::FailsafeEnter => "FAILSAFE_ENTER",
        ipc::Operation::FailsafeLeave => "FAILSAFE_LEAVE",
    }
}
