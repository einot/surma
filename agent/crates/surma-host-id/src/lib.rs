//! The program that creates the host ID once (ADR 0005 D7, D8, D11;
//! docs/linux-agent-security-spec.md §9 Host ID).
//!
//! It is the only one of Surma's programs that runs as root. It therefore does
//! nothing else, ends at once, reads the content of no file and no environment
//! variable, and never replaces an ID that exists. It does not check its user
//! or its privileges: its unit confines it. It does refuse to run with GID 0,
//! because its GID is the group it judges the directories against (ADR 0005
//! D7, D8).
//!
//! The Linux I/O that the agent's programs share is in `surma-agent-io`, and
//! the form of the ID in `surma-agent-core`. On any operating system other
//! than Linux, [`run`] only logs the exit line and returns exit code 3
//! (ADR 0004 A44).

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("surma-host-id supports Linux on x86_64 and aarch64 only (ADR 0004 A37)");

#[cfg(target_os = "linux")]
mod create;
#[cfg(target_os = "linux")]
mod start;

#[cfg(target_os = "linux")]
pub use create::{Created, create};

use surma_agent_core::Exit;
use surma_agent_io::log;

/// The binary: `std::process::exit(i32::from(run()))`. 0, or the code of the
/// exit that was logged (ADR 0005 D7).
pub fn run() -> u8 {
    match outcome() {
        Ok(()) => 0,
        Err(exit) => {
            log::exit(exit);
            exit.code()
        }
    }
}

#[cfg(target_os = "linux")]
fn outcome() -> Result<(), Exit> {
    start::start()
}

/// Built for another operating system (ADR 0005 D7).
#[cfg(not(target_os = "linux"))]
fn outcome() -> Result<(), Exit> {
    Err(Exit::NotLinux)
}
