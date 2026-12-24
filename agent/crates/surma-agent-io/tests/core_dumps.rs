//! `disable_core_dumps` (ADR 0005 D7 "No core dumps", "Public interfaces",
//! `surma-agent-io`, and Test plan), in a process of its own: the setting is
//! the whole process's.
//!
//! The test starts its own executable again as the child. It must be the
//! child's parent: where Yama restricts tracing to a process's descendants,
//! any other process is refused without this measure too. For the same reason
//! the parent's first open of the child's memory must succeed.
//!
//! It needs only Linux, and a user without `CAP_SYS_PTRACE` who is not root.

#![cfg(target_os = "linux")]
#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{DumpableBehavior, dumpable_behavior};
use surma_agent_io::{clear_inheritable_and_ambient, disable_core_dumps};

/// The name of the test, which the child is started with.
const NAME: &str = "core_dumps_are_disabled";
/// Set only in the child.
const CHILD: &str = "SURMA_AGENT_IO_CORE_DUMPS_CHILD";
const STARTED: &str = "surma-core-dumps-started";
const DISABLED: &str = "surma-core-dumps-disabled";
const LIMIT: Duration = Duration::from_secs(30);
const CAP_SYS_PTRACE: u64 = 1 << 19;

/// The lines of `source`, read by a thread so that a wait can have a limit.
fn lines(source: impl std::io::Read + Send + 'static) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(source).lines() {
            let Ok(line) = line else { break };
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    receiver
}

/// Waits for a line that holds `marker`. The test harness may print on the
/// same line.
fn wait_for(lines: &Receiver<String>, marker: &str) {
    let deadline = Instant::now() + LIMIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match lines.recv_timeout(left) {
            Ok(line) if line.contains(marker) => return,
            Ok(_) => {}
            Err(e) => panic!("the child did not print {marker:?}: {e}"),
        }
    }
}

fn assert_not_dumpable(when: &str) {
    assert!(
        matches!(dumpable_behavior(), Ok(DumpableBehavior::NotDumpable)),
        "the process is dumpable {when}"
    );
}

fn child() {
    let input = lines(std::io::stdin());
    let go_on = || {
        input
            .recv_timeout(LIMIT)
            .expect("no line from the parent in 30 s");
    };

    println!("\n{STARTED}");
    go_on();

    assert_eq!(disable_core_dumps(), Ok(()));
    assert_not_dumpable("after disable_core_dumps");

    assert_eq!(clear_inheritable_and_ambient(), Ok(()));
    assert_not_dumpable("after clear_inheritable_and_ambient");

    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        assert_not_dumpable("in a second thread");
        let _ = sender.send(());
    });
    receiver
        .recv_timeout(LIMIT)
        .expect("the check in a second thread failed");

    let entries: Vec<_> = std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd cannot be listed")
        .collect::<Result<_, _>>()
        .expect("/proc/self/fd cannot be listed");
    assert!(!entries.is_empty(), "/proc/self/fd is empty");

    println!("\n{DISABLED}");
    go_on();
}

/// Ends the child, also when the test fails.
struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// With `CAP_SYS_PTRACE` the second open would succeed although the process
/// is not dumpable.
fn assert_unprivileged() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .unwrap_or_else(|| panic!("no {name} in status"))
    };
    let uids: Vec<&str> = field("Uid:").split_whitespace().collect();
    assert!(
        uids[0] != "0" && uids[1] != "0",
        "this test must not run as root: run it as an ordinary user"
    );
    let effective = u64::from_str_radix(field("CapEff:").trim(), 16).unwrap();
    assert!(
        effective & CAP_SYS_PTRACE == 0,
        "this test must run without CAP_SYS_PTRACE"
    );
}

fn say_go_on(to: &mut ChildStdin) {
    writeln!(to, "go on").expect("the child is gone");
    to.flush().expect("the child is gone");
}

#[test]
fn core_dumps_are_disabled() {
    if std::env::var_os(CHILD).is_some() {
        child();
        return;
    }
    assert_unprivileged();

    let mut guard = Guard(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut input = guard.0.stdin.take().unwrap();
    let output = lines(guard.0.stdout.take().unwrap());
    let memory = format!("/proc/{}/mem", guard.0.id());

    wait_for(&output, STARTED);
    if let Err(e) = File::open(&memory) {
        panic!("{memory} cannot be opened before the call, so this test proves nothing: {e}");
    }
    say_go_on(&mut input);

    wait_for(&output, DISABLED);
    match File::open(&memory) {
        Ok(_) => panic!("{memory} can still be opened"),
        Err(e) => assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}"),
    }
    say_go_on(&mut input);

    let deadline = Instant::now() + LIMIT;
    let status = loop {
        if let Some(status) = guard.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the child did not end in 30 s");
        thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "the child failed: {status}");
}
