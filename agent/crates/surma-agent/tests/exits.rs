//! The built `surma-agent`, run as a subprocess (ADR 0005 D7 "Network Agent"
//! steps 1 and 2, "Log lines added", "Exit codes" and "Test plan"; ADR 0004
//! D9, A44; spec §44 "Agent process tests").
//!
//! An argument gives 2 whatever the environment. Without one, a process that
//! does not have the Network Agent's privileges gives 10. The Network Agent
//! does not read `NOTIFY_SOCKET` (D7), so an invalid one causes no line. Any
//! other OS gives 3.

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

/// The binary, with `/dev/null` as standard input. Every test sets or removes
/// `NOTIFY_SOCKET` itself.
fn agent() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_surma-agent"));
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
            "surma-agent had not ended after 10 s"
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

#[test]
#[cfg(target_os = "linux")]
fn an_argument_exits_2() {
    // The arguments are checked first: without one this would give 10.
    let (code, stderr) = run(agent().arg("x").env("NOTIFY_SOCKET", "run/x"));
    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!(stderr, "<2>exit name=Usage code=2\n");
}

/// The value of a line of `/proc/self/status`.
#[cfg(target_os = "linux")]
fn status_field(status: &str, name: &str) -> String {
    let prefix = format!("{name}:");
    status
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {name} in /proc/self/status"))
        .trim()
        .to_string()
}

/// A capability set of `/proc/self/status` as 16 lowercase hexadecimal digits.
#[cfg(target_os = "linux")]
fn status_set(status: &str, name: &str) -> String {
    let value = u64::from_str_radix(&status_field(status, name), 16).unwrap();
    format!("{value:016x}")
}

#[test]
#[cfg(target_os = "linux")]
fn unexpected_privileges_exit_10() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let uids = status_field(&status, "Uid");
    let mut uids = uids.split_whitespace();
    let uid = uids.next().unwrap();
    let euid = uids.next().unwrap();
    let gids = status_field(&status, "Gid");
    let mut gids = gids.split_whitespace();
    let gid = gids.next().unwrap();
    let egid = gids.next().unwrap();
    let groups = status_field(&status, "Groups")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(",");
    let groups = if groups.is_empty() {
        "-".to_string()
    } else {
        groups
    };

    let (code, stderr) = run(agent().env("NOTIFY_SOCKET", "run/x"));
    assert_eq!(code, Some(10), "{stderr}");

    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(lines.len(), 2, "{stderr}");
    assert_eq!(lines[1], "<2>exit name=Environment code=10");

    let rest = lines[0]
        .strip_prefix("<3>privileges_unexpected ")
        .unwrap_or_else(|| panic!("{stderr}"));
    let fields: Vec<(&str, &str)> = rest
        .split(' ')
        .map(|field| field.split_once('=').unwrap_or_else(|| panic!("{stderr}")))
        .collect();
    let names: Vec<&str> = fields.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        [
            "uid",
            "euid",
            "gid",
            "egid",
            "groups",
            "no_new_privs",
            "effective",
            "permitted",
            "inheritable",
            "ambient",
            "bounding"
        ]
    );
    let value = |i: usize| fields[i].1;

    assert_eq!(value(0), uid);
    assert_eq!(value(1), euid);
    assert_eq!(value(2), gid);
    assert_eq!(value(3), egid);
    assert_eq!(value(4), groups);
    assert_eq!(value(5), status_field(&status, "NoNewPrivs"));
    // What the new program holds as effective and permitted follows from the
    // exec, so only their form is checked.
    for i in [6, 7] {
        let set = value(i);
        assert_eq!(set.len(), 16, "{stderr}");
        assert!(
            set.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{stderr}"
        );
    }
    assert_eq!(value(8), status_set(&status, "CapInh"));
    assert_eq!(value(9), status_set(&status, "CapAmb"));
    assert_eq!(value(10), status_set(&status, "CapBnd"));
}

#[test]
#[cfg(not(target_os = "linux"))]
fn other_os_exits_3() {
    let (code, stderr) = run(agent().env_remove("NOTIFY_SOCKET"));
    assert_eq!(code, Some(3), "{stderr}");
}

#[test]
#[cfg(not(target_os = "linux"))]
fn other_os_exits_3_with_an_argument() {
    let (code, stderr) = run(agent().arg("x").env_remove("NOTIFY_SOCKET"));
    assert_eq!(code, Some(3), "{stderr}");
}
