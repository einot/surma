//! `OPEN_FLAGS` and `open_for_reading` (ADR 0004 D4 step 2; ADR 0005 "Public
//! interfaces", `surma-agent-io`; spec §9, §35).
//!
//! These tests need only Linux.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use surma_agent_io::{OPEN_FLAGS, open_for_reading};

/// A directory under the system temporary directory, removed when it is
/// dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TempDir {
        // `create_dir`: an existing path is an error, so `Drop` only ever
        // deletes a directory this test created.
        for n in 0..100 {
            let name = format!("surma-agent-io-open-{label}-{}-{n}", std::process::id());
            let path = std::env::temp_dir().join(name);
            match std::fs::create_dir(&path) {
                Ok(()) => return TempDir(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("cannot create {path:?}: {e}"),
            }
        }
        panic!("no unused temporary directory name for {label} after 100 tries");
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// There is no FIFO API in std or rustix's enabled features, so `mkfifo` makes
/// them.
fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(status.success(), "mkfifo {path:?}");
}

/// Runs `body` in a thread, so that an open that never returns fails the test
/// instead of hanging it.
fn limited(body: fn()) {
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        body();
        let _ = sender.send(());
    });
    match receiver.recv_timeout(Duration::from_secs(30)) {
        Ok(()) => {}
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("open_for_reading did not return in 30 s"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(thread.join().unwrap_err())
        }
    }
}

#[test]
fn open_flags_value() {
    // O_NONBLOCK (2048) | O_NOCTTY (256)
    assert_eq!(OPEN_FLAGS, 2304);
}

#[test]
fn open_for_reading_does_not_block_on_a_fifo() {
    limited(|| {
        let dir = TempDir::new("fifo");
        let path = dir.path().join("fifo");
        mkfifo(&path);

        // A blocking open of a FIFO with no writer waits for one forever.
        let opened = open_for_reading(&path);
        assert!(opened.is_ok(), "{:?}", opened.err());
    });
}
