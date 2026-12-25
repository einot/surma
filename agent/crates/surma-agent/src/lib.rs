//! The Network Agent (ADR 0005 D4, D5, D6, D7, D11;
//! docs/linux-agent-security-spec.md §4, §9, §12, §16, §33, §41, §54).
//!
//! This crate holds the Network Agent's start order, its inputs, the session
//! ID, the connection to the Firewall Helper, the loop and its watchdog. The
//! Linux I/O that the agent's programs share is in `surma-agent-io`.
//! Everything that can be computed without the operating system is in
//! `surma-agent-core`. On any operating system other than Linux, [`run`] only
//! logs the exit line and returns exit code 3 (ADR 0004 A44).
//!
//! The process has no capability. It offers the saved ruleset to the helper
//! and keeps the connection; it does not contact the controller yet (#41). It
//! installs no signal handler (spec §54) and starts one thread besides its
//! loop: the watchdog, which ends the process when the loop hangs (ADR 0005
//! D6; spec §33). It tells systemd nothing.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("surma-agent supports Linux on x86_64 and aarch64 only (ADR 0004 A37)");

#[cfg(target_os = "linux")]
mod connect;
#[cfg(target_os = "linux")]
mod inputs;
#[cfg(target_os = "linux")]
mod serve;
#[cfg(target_os = "linux")]
mod start;
#[cfg(target_os = "linux")]
mod sys;
#[cfg(target_os = "linux")]
mod watchdog;

#[cfg(target_os = "linux")]
pub use connect::{ConnectError, connect_helper};
#[cfg(target_os = "linux")]
pub use inputs::{AgentInputs, read_agent_conf, read_agent_inputs, read_saved_ruleset};
#[cfg(target_os = "linux")]
pub use serve::serve;
#[cfg(target_os = "linux")]
pub use surma_agent_io::{Channel, Clock, InputError, InputErrorKind, InputFile, Owners, Paths};
#[cfg(target_os = "linux")]
pub use sys::session_id;
#[cfg(target_os = "linux")]
pub use watchdog::start_watchdog;

use surma_agent_core::Exit;
use surma_agent_io::log;

/// The binary: `std::process::exit(i32::from(run()))`. Runs the start order
/// and the loop (ADR 0005 D7) and returns the exit code of the fatal error
/// that ended them, after logging it (ADR 0004 D9, D10). Off Linux it logs
/// the exit line and returns 3, whatever the arguments (ADR 0004 A44).
pub fn run() -> u8 {
    let exit = outcome();
    log::exit(exit);
    exit.code()
}

#[cfg(target_os = "linux")]
fn outcome() -> Exit {
    start::start()
}

/// Built for another operating system (ADR 0005 D7).
#[cfg(not(target_os = "linux"))]
fn outcome() -> Exit {
    Exit::NotLinux
}
