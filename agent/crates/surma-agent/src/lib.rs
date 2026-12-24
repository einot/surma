//! The Surma host agent, single-process build (ADR 0004 D2, D3, D9;
//! docs/linux-agent-security-spec.md §4, §9, §41, §53, §54).
//!
//! This crate holds the start order, the bootstrap inputs, the session ID,
//! the notify socket and `poll`. The other Linux I/O, which the agent's
//! programs share, is in `surma-agent-io` (ADR 0005 D11). Everything that can
//! be computed without the operating system is in `surma-agent-core`. On any
//! operating system other than Linux, [`run`] only logs the exit line and
//! returns exit code 3 (A44).
//!
//! The process installs no signal handler and starts no thread (ADR 0004 D9;
//! spec §54).

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("surma-agent supports Linux on x86_64 and aarch64 only (ADR 0004 A37)");

#[cfg(target_os = "linux")]
mod inputs;
#[cfg(target_os = "linux")]
mod notify;
#[cfg(target_os = "linux")]
mod start;
#[cfg(target_os = "linux")]
mod sys;

#[cfg(target_os = "linux")]
pub use inputs::{read_agent_conf, read_helper_inputs, read_saved_ruleset};
#[cfg(target_os = "linux")]
pub use notify::Notifier;
#[cfg(target_os = "linux")]
pub use surma_agent_io::{
    Channel, Clock, InputError, InputErrorKind, InputFile, OPEN_FLAGS, Owners, Paths, channel_pair,
    open_for_reading,
};
#[cfg(target_os = "linux")]
pub use sys::session_id;

use surma_agent_core::Exit;
use surma_agent_io::log;

/// The binary: `std::process::exit(i32::from(run()))`. Runs the start order
/// and the combined loop (ADR 0004 D3, D6) and returns the exit code of the
/// fatal error that ended them (D9), after logging it (D10). Off Linux it
/// logs the exit line and returns 3 (D2, D10, A44).
pub fn run() -> u8 {
    let exit = outcome();
    log::exit(exit);
    exit.code()
}

#[cfg(target_os = "linux")]
fn outcome() -> Exit {
    start::start()
}

/// Built for another operating system (ADR 0004 D2).
#[cfg(not(target_os = "linux"))]
fn outcome() -> Exit {
    Exit::NotLinux
}
