//! Shared fixtures for the `surma-agent` Tier 2 tests (ADR 0004 D15; spec
//! §44 "Agent process tests").
//!
//! It provides the vector file loader, temporary directories, file modes,
//! FIFOs and the test user's uid. Expected values come from the spec and the
//! ADR, never from the crate under test.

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

use std::fmt::Write as _;
use std::fs::Permissions;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// Vector file
// ---------------------------------------------------------------------------

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/ruleset/vectors.txt"
));

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn hex_of(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        write!(s, "{x:02x}").unwrap();
    }
    s
}

fn vector_field(name: &str, field: &str) -> &'static str {
    let head = format!("vector {name}");
    let prefix = format!("{field} ");
    VECTORS
        .lines()
        .skip_while(|l| *l != head)
        .take_while(|l| *l != "end")
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {field} in vector {name}"))
}

pub fn vector_bytes(name: &str) -> Vec<u8> {
    hex(vector_field(name, "ruleset"))
}

pub fn vector_signature(name: &str) -> Vec<u8> {
    hex(vector_field(name, "signature"))
}

/// The `key <id>` line of the vector file.
pub fn vector_key(id: u8) -> [u8; 32] {
    let prefix = format!("key {id} ");
    let line = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no key {id}"));
    hex(line).try_into().unwrap()
}

/// The saved file of a vector: the ruleset bytes, then its signature.
pub fn file_of(name: &str) -> Vec<u8> {
    let mut file = vector_bytes(name);
    file.extend_from_slice(&vector_signature(name));
    file
}

/// Host ID of vector `minimal` (spec §24 "Common setup").
pub const HOST_ID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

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
            let name = format!("surma-agent-{label}-{}-{n}", std::process::id());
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
