//! The built binary, run as a subprocess (ADR 0004 D3 order, D9 codes, D15
//! Tier 2; spec §44 "Agent process tests").
//!
//! An extra argument gives 2 whatever the environment, an invalid
//! `NOTIFY_SOCKET` gives 10 before any input is read, a missing configuration
//! gives 11 (as a non-root user, with no `/etc/surma`), and any other OS gives
//! 3. Codes 12 and 13, 10 from a failed notify connect, and the owner check of
//! a single file need injected faults or another user's file and are left to
//! review (ADR 0004 D15).

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[cfg(target_os = "linux")]
mod common;

use std::process::{Command, Stdio};

/// The binary, with no standard input. Every test sets or removes
/// `NOTIFY_SOCKET` itself.
fn agent() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_surma-agent"));
    command.stdin(Stdio::null());
    command
}

#[test]
#[cfg(target_os = "linux")]
fn extra_argument_exits_2() {
    // The arguments are checked first: the NOTIFY_SOCKET would give 10.
    let status = agent()
        .arg("x")
        .env("NOTIFY_SOCKET", "run/x")
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
}

#[test]
#[cfg(target_os = "linux")]
fn invalid_notify_socket_exits_10() {
    // A relative path is invalid (D8). No input file has been read by then:
    // missing inputs would give 11.
    let status = agent().env("NOTIFY_SOCKET", "run/x").status().unwrap();
    assert_eq!(status.code(), Some(10));
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "Tier 2: needs a non-root user and no /etc/surma"]
fn missing_config_exits_11() {
    assert!(
        !std::path::Path::new("/etc/surma").exists(),
        "this test needs a host without /etc/surma: it expects the missing directory to give 11"
    );
    let dir = common::TempDir::new("exits");
    assert_ne!(
        dir.uid(),
        0,
        "this test must run as a non-root user: root gives 10 (D3 step 2)"
    );

    let status = agent().env_remove("NOTIFY_SOCKET").status().unwrap();
    assert_eq!(status.code(), Some(11));
}

#[test]
#[cfg(not(target_os = "linux"))]
fn other_os_exits_3() {
    let status = agent().env_remove("NOTIFY_SOCKET").status().unwrap();
    assert_eq!(status.code(), Some(3));
}
