//! The built `surma-host-id`, run as a subprocess (ADR 0005 D7 "Log lines
//! added" and "Exit codes", D8, and "Test plan"; spec §44 "Agent process
//! tests").
//!
//! An argument gives 2. Without one, on a host without `/etc/surma`, the ID
//! cannot be created: 14, after the reason (spec §9). With GID 0 the program
//! ends with 10 before it looks, so that test needs another GID. Any other OS
//! gives 3.
//!
//! As root the program could create a real host ID, so the Linux tests refuse
//! to start it where `/etc/surma` exists.

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The binary, with `/dev/null` as standard input.
fn host_id() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_surma-host-id"));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The exit code and standard error, of a process that ends within 10 s.
fn run(command: &mut Command) -> (Option<i32>, String) {
    let mut child = Guard(command.spawn().unwrap());
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "surma-host-id had not ended after 10 s"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let mut stderr = String::new();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    (status.code(), stderr)
}

/// Fails unless `/etc/surma` certainly does not exist.
#[cfg(target_os = "linux")]
fn require_no_config_dir() {
    match std::fs::symlink_metadata("/etc/surma") {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        other => panic!(
            "/etc/surma exists or cannot be checked ({other:?}); surma-host-id is not \
             started, because it could create a real host ID there"
        ),
    }
}

/// Fails if the program would start with GID 0.
#[cfg(target_os = "linux")]
fn require_another_gid_than_0() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let gid = status
        .lines()
        .find_map(|line| line.strip_prefix("Gid:"))
        .and_then(|ids| ids.split_whitespace().next())
        .expect("no Gid in /proc/self/status");
    assert_ne!(
        gid, "0",
        "this test cannot run with GID 0, with which surma-host-id ends with 10 before it \
         looks for /etc/surma; run it as an ordinary user"
    );
}

#[test]
#[cfg(target_os = "linux")]
fn an_argument_exits_2() {
    require_no_config_dir();
    let (code, stderr) = run(host_id().arg("x"));
    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!(stderr, "<2>exit name=Usage code=2\n");
}

#[test]
#[cfg(target_os = "linux")]
fn without_a_configuration_directory_it_exits_14() {
    require_no_config_dir();
    require_another_gid_than_0();
    let (code, stderr) = run(&mut host_id());
    assert_eq!(code, Some(14), "{stderr}");
    assert_eq!(
        stderr,
        concat!(
            "<3>input_error file=config_dir kind=missing line=0 errno=0\n",
            "<3>host_id_not_created errno=2\n",
            "<2>exit name=HostIdFailed code=14\n"
        )
    );
}

#[test]
#[cfg(not(target_os = "linux"))]
fn other_os_exits_3() {
    let (code, stderr) = run(&mut host_id());
    assert_eq!(code, Some(3), "{stderr}");
    assert_eq!(stderr, "<2>exit name=NotLinux code=3\n");
}

#[test]
#[cfg(not(target_os = "linux"))]
fn other_os_exits_3_with_an_argument() {
    let (code, stderr) = run(host_id().arg("x"));
    assert_eq!(code, Some(3), "{stderr}");
    assert_eq!(stderr, "<2>exit name=NotLinux code=3\n");
}
