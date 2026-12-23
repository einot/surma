//! The Linux I/O that the agent's programs share (ADR 0005 D11; ADR 0004 D4,
//! D5, D10; docs/linux-agent-security-spec.md §9, §16, §36).
//!
//! This crate holds the IPC channel, the file checks of the bootstrap
//! inputs, the clock, random bytes and logging to stderr. Everything that
//! can be computed without the operating system is in `surma-agent-core`. On
//! any operating system other than Linux, only [`log::line`], [`log::exit`]
//! and the priorities of [`log`] exist.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("surma-agent-io supports Linux on x86_64 and aarch64 only (ADR 0004 A37)");

pub mod log;

#[cfg(target_os = "linux")]
mod channel;
#[cfg(target_os = "linux")]
mod files;
#[cfg(target_os = "linux")]
mod sys;

#[cfg(target_os = "linux")]
pub use channel::{Channel, channel_pair};
#[cfg(target_os = "linux")]
pub use files::{
    InputError, InputErrorKind, InputFile, OPEN_FLAGS, Owners, Paths, check_directory,
    open_for_reading, read_checked,
};
#[cfg(target_os = "linux")]
pub use sys::{Clock, errno, random_bytes};
