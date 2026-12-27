//! The Linux I/O that the agent's programs share (ADR 0005 D11; ADR 0004 D4,
//! D5, D10; docs/linux-agent-security-spec.md §9, §10, §13, §16, §36, §53).
//!
//! This crate holds the IPC channel, the file checks of the bootstrap
//! inputs, reading the host ID, the privilege queries and their check,
//! disabling core dumps, `poll`, the clock, random bytes, logging to stderr
//! and the path of the helper's socket. Everything that can be computed
//! without the operating system is in `surma-agent-core`. On any operating
//! system other than Linux, only [`log::line`], [`log::exit`] and the
//! priorities of [`log`] exist.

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
mod poll;
#[cfg(target_os = "linux")]
mod privileges;
#[cfg(target_os = "linux")]
mod sys;

#[cfg(target_os = "linux")]
pub use channel::Channel;
#[cfg(target_os = "linux")]
pub use files::{
    Access, InputError, InputErrorKind, InputFile, OPEN_FLAGS, Owners, Paths, Required,
    WrongAccess, check_directory, open_for_reading, read_checked, read_host_id,
};
#[cfg(target_os = "linux")]
pub use poll::wait;
#[cfg(target_os = "linux")]
pub use privileges::{
    ServiceIds, check_privileges, clear_inheritable_and_ambient, disable_core_dumps, own_gid,
    parent_is_visible, privileges,
};
#[cfg(target_os = "linux")]
pub use sys::{Clock, errno, random_bytes};

/// The name systemd binds the Firewall Helper's socket to. The helper checks
/// it and the Network Agent connects to it (ADR 0005 D4; spec §16).
#[cfg(target_os = "linux")]
pub const SOCKET_PATH: &str = "/run/surma/helper.sock";
