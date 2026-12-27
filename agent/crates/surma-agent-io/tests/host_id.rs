//! `read_host_id`: `identity/` and `host-id` below the configuration
//! directory (ADR 0005 D2, D7, D8, "Public interfaces", `surma-agent-io`; ADR
//! 0004 D4 file checks; spec §9, §35), in temporary directories with `Owners`
//! set to the test user and to the directory's group.
//!
//! A wrong owner or group is arranged by naming another ID in `Owners`.
//!
//! These tests need only Linux.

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

use std::os::unix::fs::{MetadataExt, symlink};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use common::{TempDir, chmod, make_dir, mkfifo, write_file};
use surma_agent_io::{
    Access, InputError, InputErrorKind, InputFile, Owners, Paths, Required, WrongAccess,
    read_host_id,
};

const HOST_ID_TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff\n";
const HOST_ID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

/// `etc/identity/host-id`, correct, and an empty `var`.
struct Layout {
    dir: TempDir,
    me: u32,
    gid: u32,
}

impl Layout {
    fn new(label: &str) -> Layout {
        let dir = TempDir::new(label);
        let me = dir.uid();
        let gid = std::fs::metadata(dir.path()).unwrap().gid();
        let layout = Layout { dir, me, gid };
        make_dir(&layout.config(), 0o750);
        make_dir(&layout.identity(), 0o750);
        make_dir(&layout.state(), 0o700);
        write_file(&layout.host_id(), HOST_ID_TEXT.as_bytes(), 0o640);
        layout
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("etc")
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("var")
    }

    fn identity(&self) -> PathBuf {
        self.config().join("identity")
    }

    fn host_id(&self) -> PathBuf {
        self.identity().join("host-id")
    }

    fn paths(&self) -> Paths {
        Paths {
            config_dir: self.config(),
            state_dir: self.state(),
        }
    }

    fn owners(&self) -> Owners {
        Owners {
            config_uid: self.me,
            state_uid: self.me,
            own_gid: self.gid,
            shared_gid: self.gid,
        }
    }

    /// What was found on a path of this layout of mode `mode`, and what D2
    /// requires of `identity/` (max 0750, min 0010).
    fn identity_access(&self, mode: u32) -> WrongAccess {
        WrongAccess {
            found: Access {
                uid: self.me,
                gid: self.gid,
                mode,
            },
            required: Required {
                uid: self.me,
                gid: Some(self.gid),
                max_mode: 0o750,
                min_mode: 0o010,
            },
        }
    }

    /// As `identity_access`, for `host-id` (max 0640, min 0040).
    fn host_id_access(&self, mode: u32) -> WrongAccess {
        WrongAccess {
            found: Access {
                uid: self.me,
                gid: self.gid,
                mode,
            },
            required: Required {
                uid: self.me,
                gid: Some(self.gid),
                max_mode: 0o640,
                min_mode: 0o040,
            },
        }
    }

    fn read(&self) -> Result<[u8; 16], InputError> {
        read_host_id(&self.paths(), &self.owners())
    }
}

fn error(file: InputFile, kind: InputErrorKind) -> InputError {
    InputError { file, kind }
}

fn identity_error(kind: InputErrorKind) -> Result<[u8; 16], InputError> {
    Err(error(InputFile::IdentityDir, kind))
}

fn host_id_error(kind: InputErrorKind) -> Result<[u8; 16], InputError> {
    Err(error(InputFile::HostId, kind))
}

#[test]
fn a_correct_host_id() {
    let l = Layout::new("ok");
    assert_eq!(l.read(), Ok(HOST_ID));
}

#[test]
fn identity_dir_failures() {
    use InputErrorKind::{Missing, Mode, NotDirectory, Owner, Symlink};

    let l = Layout::new("dir-missing");
    std::fs::remove_dir_all(l.identity()).unwrap();
    assert_eq!(l.read(), identity_error(Missing));

    // A symlink to a good directory.
    let l = Layout::new("dir-symlink");
    let real = l.config().join("identity-real");
    std::fs::rename(l.identity(), &real).unwrap();
    symlink(&real, l.identity()).unwrap();
    assert_eq!(l.read(), identity_error(Symlink));

    let l = Layout::new("dir-file");
    std::fs::remove_dir_all(l.identity()).unwrap();
    write_file(&l.identity(), HOST_ID_TEXT.as_bytes(), 0o640);
    assert_eq!(l.read(), identity_error(NotDirectory));

    // Group-writable, then world-writable.
    for mode in [0o775, 0o757] {
        let l = Layout::new("dir-mode");
        chmod(&l.identity(), mode);
        let wrong = l.identity_access(mode);
        assert_eq!(l.read(), identity_error(Mode(wrong)), "mode {mode:o}");
    }

    let l = Layout::new("dir-owner");
    let owners = Owners {
        config_uid: l.me + 1,
        ..l.owners()
    };
    let got = read_host_id(&l.paths(), &owners);
    let mut wrong = l.identity_access(0o750);
    wrong.required.uid = l.me + 1;
    assert_eq!(got, identity_error(Owner(wrong)));
}

/// D2: `identity/` and `host-id` have the group `surma`, which is
/// `shared_gid`. The service's own group plays no part.
#[test]
fn a_wrong_group_of_the_identity_dir() {
    let l = Layout::new("dir-group");
    let owners = Owners {
        shared_gid: l.gid + 1,
        ..l.owners()
    };
    let got = read_host_id(&l.paths(), &owners);
    let mut wrong = l.identity_access(0o750);
    wrong.required.gid = Some(l.gid + 1);
    assert_eq!(got, identity_error(InputErrorKind::Group(wrong)));

    let owners = Owners {
        own_gid: l.gid + 1,
        ..l.owners()
    };
    assert_eq!(read_host_id(&l.paths(), &owners), Ok(HOST_ID));
}

/// D7 and the test plan: a mode of 0050 passes the check of the directory, but
/// shuts out its owner, so the look at `host-id` gives `EACCES` (13).
#[test]
fn an_identity_dir_that_its_owner_cannot_enter() {
    let l = Layout::new("dir-0050");
    assert_ne!(
        l.me, 0,
        "this test proves nothing as root, which may enter a directory of mode 0050; \
         run it as an ordinary user"
    );
    chmod(&l.identity(), 0o050);

    let got = l.read();
    // So that the directory can be removed.
    chmod(&l.identity(), 0o750);

    assert_eq!(got, host_id_error(InputErrorKind::Io { errno: 13 }));
}

#[test]
fn host_id_file_failures() {
    use InputErrorKind::{Malformed, Missing, Mode, NotRegular, Symlink, TooLarge};

    let l = Layout::new("file-missing");
    std::fs::remove_file(l.host_id()).unwrap();
    assert_eq!(l.read(), host_id_error(Missing));

    let l = Layout::new("file-symlink");
    let target = l.dir.path().join("elsewhere");
    write_file(&target, HOST_ID_TEXT.as_bytes(), 0o640);
    std::fs::remove_file(l.host_id()).unwrap();
    symlink(&target, l.host_id()).unwrap();
    assert_eq!(l.read(), host_id_error(Symlink));

    // A FIFO must be refused without waiting for a writer. The call runs in a
    // thread of its own, so that an implementation that blocks fails the test
    // after 5 s instead of hanging it. The layout stays on this thread, which
    // removes it also then.
    let l = Layout::new("file-fifo");
    std::fs::remove_file(l.host_id()).unwrap();
    mkfifo(&l.host_id());
    let (paths, owners) = (l.paths(), l.owners());
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        let _ = sender.send(read_host_id(&paths, &owners));
    });
    match receiver.recv_timeout(Duration::from_secs(5)) {
        Ok(got) => assert_eq!(got, host_id_error(NotRegular)),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!("read_host_id did not return in 5 s on a FIFO")
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(thread.join().unwrap_err())
        }
    }

    for mode in [0o664, 0o646] {
        let l = Layout::new("file-mode");
        chmod(&l.host_id(), mode);
        let wrong = l.host_id_access(mode);
        assert_eq!(l.read(), host_id_error(Mode(wrong)), "mode {mode:o}");
    }

    // A good UUID, an LF and one more byte: 38 bytes, over the limit of 37.
    let l = Layout::new("file-large");
    let text = format!("{HOST_ID_TEXT}x");
    assert_eq!(text.len(), 38);
    write_file(&l.host_id(), text.as_bytes(), 0o640);
    assert_eq!(l.read(), host_id_error(TooLarge));

    // 37 bytes, within the limit, that are no UUID.
    let l = Layout::new("file-malformed");
    let text = format!("{}\n", "z".repeat(36));
    assert_eq!(text.len(), 37);
    write_file(&l.host_id(), text.as_bytes(), 0o640);
    assert_eq!(l.read(), host_id_error(Malformed));

    // The all-zero UUID is invalid.
    let l = Layout::new("file-zero");
    let text = "00000000-0000-0000-0000-000000000000\n";
    write_file(&l.host_id(), text.as_bytes(), 0o640);
    assert_eq!(l.read(), host_id_error(Malformed));
}

/// The file of the former single process, `<state_dir>/host-id`, is not read.
#[test]
fn a_host_id_in_the_state_directory_is_not_used() {
    let l = Layout::new("state-only");
    std::fs::remove_dir_all(l.identity()).unwrap();
    let old = l.state().join("host-id");
    write_file(&old, HOST_ID_TEXT.as_bytes(), 0o640);
    assert_eq!(l.read(), identity_error(InputErrorKind::Missing));
}
