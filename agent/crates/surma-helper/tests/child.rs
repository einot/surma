//! The tests of `surma-helper` that start this executable again:
//! `Listener::from_stdin` (ADR 0005 D4 "The Helper's start", "Public
//! interfaces", `surma-helper`), and `serve` in a process without any
//! capability (D7 step 6, "Exit codes", "Test plan").
//!
//! They are apart from `listener.rs` on purpose. A child between fork and exec
//! holds copies of all descriptors of the test program, so the hang-up test
//! there could find its client still open. Test programs run one after
//! another, so a process started here cannot disturb it.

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

mod common;

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{TempDir, helper_inputs, listening_socket};
use surma_agent_core::{Exit, NotifyTarget};
use surma_agent_io::{Clock, clear_inheritable_and_ambient, privileges};
use surma_helper::{Listener, ListenerError, serve};

/// Set for the child only: this process is to do the check itself.
const CHILD: &str = "SURMA_HELPER_TEST_CHILD";
/// Printed by the child after its check, so that a child that ran no test
/// cannot pass.
const CHECKED: &str = "child-checked";

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs the test `name` of this executable again, with `stdin` as standard
/// input, at most 30 s.
fn run_child(name: &str, stdin: Stdio) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, "1")
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = Guard(command.spawn().unwrap());

    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the child had not ended after 30 s"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let mut out = String::new();
    let mut err = String::new();
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert!(status.success(), "the child failed:\n{out}\n{err}");
    assert!(out.contains(CHECKED), "the child checked nothing:\n{out}");
}

#[test]
fn from_stdin_refuses_dev_null() {
    if std::env::var_os(CHILD).is_some() {
        let got = Listener::from_stdin().err();
        assert_eq!(got, Some(ListenerError::NotSocket));
        println!("{CHECKED}");
        return;
    }
    run_child("from_stdin_refuses_dev_null", Stdio::null());
}

/// A correct listening socket, but not at `/run/surma/helper.sock`.
#[test]
fn from_stdin_refuses_another_path() {
    if std::env::var_os(CHILD).is_some() {
        let got = Listener::from_stdin().err();
        assert_eq!(got, Some(ListenerError::WrongName));
        println!("{CHECKED}");
        return;
    }
    let dir = TempDir::new("stdin");
    let fd = listening_socket(&dir.path().join("helper.sock"));
    run_child("from_stdin_refuses_another_path", Stdio::from(fd));
}

/// D7 step 6: without `CAP_NET_ADMIN` the netlink sockets or the probe fail.
/// The child has no capability at all, so that `serve` can never change a real
/// firewall.
#[test]
fn serve_without_any_capability_is_a_kernel_init_error() {
    if std::env::var_os(CHILD).is_some() {
        let held = privileges().expect("the privileges of the child");
        assert_eq!(held.effective, 0, "the child must have no capability");
        assert_eq!(held.permitted, 0, "the child must have no capability");

        let dir = TempDir::new("nocap");
        let path = dir.path().join("helper.sock");
        let listener =
            Listener::new(listening_socket(&path), &path).expect("a correct listening socket");
        let code = serve(
            listener,
            dir.uid(),
            helper_inputs(None),
            &NotifyTarget::None,
            Clock::new(),
        );
        assert_eq!(code, Exit::KernelInit);
        assert_eq!(code as u8, 12);
        println!("{CHECKED}");
        return;
    }
    // The sets are cleared for the calling thread only, so the child is started
    // from that same thread. `run_child` limits the wait.
    std::thread::spawn(|| {
        clear_inheritable_and_ambient().expect("clearing the sets");
        run_child(
            "serve_without_any_capability_is_a_kernel_init_error",
            Stdio::null(),
        );
    })
    .join()
    .expect("the thread that started the child failed");
}
