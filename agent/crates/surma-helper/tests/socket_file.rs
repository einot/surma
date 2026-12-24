//! `socket_owner`: the file checks of the socket and its directory (ADR 0005
//! D4 "The Helper's start", "Public interfaces", `surma-helper`). First the
//! directory: type, owner, mode; then the file: type, mode, owner; nothing
//! follows a symlink.
//!
//! The tests make the files as an ordinary user, so they fail as root. A
//! socket owned by root is tested in `whole_program.rs`.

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

use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use common::{TempDir, chmod, listening_socket, make_dir, write_file};
use surma_helper::{SOCKET_PATH, SocketFileError, socket_owner};

/// A directory `run` of mode 0755, in which the socket is made.
struct Layout {
    dir: TempDir,
    me: u32,
}

impl Layout {
    fn new(label: &str) -> Layout {
        let dir = TempDir::new(label);
        let me = dir.uid();
        assert_ne!(me, 0, "these tests must run as an ordinary user, not root");
        let layout = Layout { dir, me };
        make_dir(&layout.run(), 0o755);
        layout
    }

    fn run(&self) -> PathBuf {
        self.dir.path().join("run")
    }

    fn socket(&self) -> PathBuf {
        self.run().join("helper.sock")
    }

    /// The socket, with mode 0600.
    fn bind(&self) -> OwnedFd {
        let fd = listening_socket(&self.socket());
        chmod(&self.socket(), 0o600);
        fd
    }

    /// The directory's owner is the test user, and the Helper's own UID is
    /// another one.
    fn check(&self, path: &Path) -> Result<u32, SocketFileError> {
        socket_owner(path, self.me, self.me + 1)
    }
}

#[test]
fn the_socket_path() {
    assert_eq!(SOCKET_PATH, "/run/surma/helper.sock");
}

#[test]
fn a_correct_socket_gives_its_owner() {
    let l = Layout::new("sf-ok");
    let _fd = l.bind();
    assert_eq!(l.check(&l.socket()), Ok(l.me));
}

#[test]
fn a_missing_directory() {
    let l = Layout::new("sf-nodir");
    let path = l.dir.path().join("absent").join("helper.sock");
    assert_eq!(l.check(&path), Err(SocketFileError::Missing));
}

#[test]
fn a_symlink_to_a_correct_directory_is_not_a_directory() {
    let l = Layout::new("sf-dirlink");
    let _fd = l.bind();
    let link = l.dir.path().join("link");
    symlink(l.run(), &link).unwrap();
    let got = l.check(&link.join("helper.sock"));
    assert_eq!(got, Err(SocketFileError::NotDirectory));
}

#[test]
fn a_file_is_not_a_directory() {
    let l = Layout::new("sf-dirfile");
    let file = l.dir.path().join("file");
    write_file(&file, b"", 0o644);
    let got = l.check(&file.join("helper.sock"));
    assert_eq!(got, Err(SocketFileError::NotDirectory));
}

#[test]
fn a_directory_of_another_owner() {
    let l = Layout::new("sf-dirowner");
    let _fd = l.bind();
    let got = socket_owner(&l.socket(), l.me + 1, l.me + 2);
    assert_eq!(got, Err(SocketFileError::Owner));
}

#[test]
fn a_directory_writable_by_group_or_others() {
    for mode in [0o775, 0o757] {
        let l = Layout::new("sf-dirmode");
        let _fd = l.bind();
        chmod(&l.run(), mode);
        let got = l.check(&l.socket());
        assert_eq!(got, Err(SocketFileError::Mode), "mode {mode:o}");
    }
}

#[test]
fn a_missing_socket() {
    let l = Layout::new("sf-nofile");
    assert_eq!(l.check(&l.socket()), Err(SocketFileError::Missing));
}

#[test]
fn a_regular_file_is_not_a_socket() {
    let l = Layout::new("sf-regular");
    write_file(&l.socket(), b"", 0o600);
    assert_eq!(l.check(&l.socket()), Err(SocketFileError::NotSocket));
}

#[test]
fn a_symlink_to_a_correct_socket_is_not_a_socket() {
    let l = Layout::new("sf-link");
    let real = l.run().join("real.sock");
    let _fd = listening_socket(&real);
    chmod(&real, 0o600);
    symlink(&real, l.socket()).unwrap();
    assert_eq!(l.check(&l.socket()), Err(SocketFileError::NotSocket));
}

#[test]
fn a_socket_that_grants_anything_to_group_or_others() {
    for mode in [0o660, 0o606, 0o610, 0o601] {
        let l = Layout::new("sf-mode");
        let _fd = l.bind();
        chmod(&l.socket(), mode);
        let got = l.check(&l.socket());
        assert_eq!(got, Err(SocketFileError::Mode), "mode {mode:o}");
    }
}

#[test]
fn a_socket_of_the_helpers_own_uid() {
    let l = Layout::new("sf-own");
    let _fd = l.bind();
    let got = socket_owner(&l.socket(), l.me, l.me);
    assert_eq!(got, Err(SocketFileError::Owner));
}

/// The directory is judged before the file.
#[test]
fn the_directory_is_judged_first() {
    let l = Layout::new("sf-order-dir");
    chmod(&l.run(), 0o775);
    assert_eq!(l.check(&l.socket()), Err(SocketFileError::Mode));
}

/// The file's mode is judged before its owner.
#[test]
fn the_mode_of_the_socket_is_judged_before_its_owner() {
    let l = Layout::new("sf-order-file");
    let _fd = l.bind();
    chmod(&l.socket(), 0o660);
    let got = socket_owner(&l.socket(), l.me, l.me);
    assert_eq!(got, Err(SocketFileError::Mode));
}
