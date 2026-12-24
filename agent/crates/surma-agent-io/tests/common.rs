//! Shared fixtures for the `surma-agent-io` tests (ADR 0005 D11 and Test
//! plan; ADR 0004 D4 file checks; spec §44 "Agent process tests").
//!
//! It provides temporary directories, file modes and FIFOs.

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
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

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
            let name = format!("surma-agent-io-{label}-{}-{n}", std::process::id());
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
    std::fs::create_dir_all(path).unwrap();
    chmod(path, mode);
}

/// There is no FIFO API in std or rustix's enabled features, so `mkfifo` makes
/// them.
pub fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(status.success(), "mkfifo {path:?}");
}
