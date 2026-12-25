//! The Firewall Helper (ADR 0005 D3, D4, D7, D11;
//! docs/linux-agent-security-spec.md §4, §10, §13, §16, §53).
//!
//! This crate holds the Helper's start order, its bootstrap inputs, the
//! listening socket it gets from systemd, the notify socket and the loop. The
//! Linux I/O that the agent's programs share is in `surma-agent-io`.
//! Everything that can be computed without the operating system is in
//! `surma-agent-core`. On any operating system other than Linux, [`run`] only
//! logs the exit line and returns exit code 3 (ADR 0004 A44).

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("surma-helper supports Linux on x86_64 and aarch64 only (ADR 0004 A37)");

#[cfg(target_os = "linux")]
mod inputs;
#[cfg(target_os = "linux")]
mod listener;
#[cfg(target_os = "linux")]
mod notify;
#[cfg(target_os = "linux")]
mod serve;
#[cfg(target_os = "linux")]
mod start;

#[cfg(target_os = "linux")]
pub use inputs::read_helper_inputs;
#[cfg(target_os = "linux")]
pub use listener::{Accepted, Listener, ListenerError, SocketFileError, socket_owner};
#[cfg(target_os = "linux")]
pub use notify::Notifier;
#[cfg(target_os = "linux")]
pub use serve::serve;
#[cfg(target_os = "linux")]
pub use surma_agent_io::SOCKET_PATH;

use surma_agent_core::Exit;
use surma_agent_io::log;

/// The binary: `std::process::exit(i32::from(run()))`. Runs the start order
/// and the loop (ADR 0005 D7) and returns the exit code of the fatal error
/// that ended them, after logging it (ADR 0004 D9, D10). Off Linux it logs
/// the exit line and returns 3 (ADR 0004 A44).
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
