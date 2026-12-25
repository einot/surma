//! Shared fixtures for the `surma-host-id` tests (ADR 0005 D8 and "Test
//! plan"; spec §44 "Agent process tests").
//!
//! It provides temporary directories, file modes, FIFOs and a wait with a
//! limit.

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

use std::fs::Permissions;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A unique directory under the system temporary directory, removed when it
/// is dropped.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(label: &str) -> TempDir {
        // `create_dir`, not `create_dir_all`: an existing path (a leftover,
        // another user's directory, a symlink) is an error, so `Drop` only ever
        // deletes a directory this test created.
        for _ in 0..100 {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let name = format!("surma-host-id-{label}-{}-{n}", std::process::id());
            let path = std::env::temp_dir().join(name);
            match std::fs::create_dir(&path) {
                Ok(()) => {
                    let dir = TempDir { path };
                    chmod(&dir.path, 0o755);
                    return dir;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("cannot create {path:?}: {e}"),
            }
        }
        panic!("no unused temporary directory name for {label} after 100 tries");
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The uid of the test user: the owner of a directory this process made.
    pub fn uid(&self) -> u32 {
        std::fs::metadata(&self.path).unwrap().uid()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Sets the mode explicitly (the umask varies).
pub fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

pub fn write_file(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).unwrap();
    chmod(path, mode);
}

pub fn make_dir(path: &Path, mode: u32) {
    std::fs::create_dir(path).unwrap();
    chmod(path, mode);
}

/// A child process, killed when it is dropped.
pub struct Guard(pub Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Waits at most 10 s for the child to end.
pub fn wait_within(child: &mut Guard, what: &str) -> ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            return status;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{what} had not ended after 10 s"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// There is no FIFO API in std, so `mkfifo` makes them.
pub fn mkfifo(path: &Path) {
    let mut child = Guard(Command::new("mkfifo").arg(path).spawn().unwrap());
    let status = wait_within(&mut child, "mkfifo");
    assert!(status.success(), "mkfifo {path:?}");
}
