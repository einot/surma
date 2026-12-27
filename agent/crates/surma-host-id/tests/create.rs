//! `create`: the host ID file (ADR 0005 D8 "The program", steps 4 to 7,
//! "Public interfaces", `surma-host-id`, and "Test plan"; D2 for the modes;
//! spec §44 "Agent process tests").
//!
//! "Unchanged" means the same content, inode, type and mode.
//!
//! These tests need only Linux and no privilege. They run one at a time: a
//! child process that another test starts holds a copy of every descriptor,
//! and therefore of a `flock`, until it has executed its program.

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

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Barrier, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use common::{Guard, TempDir, chmod, make_dir, mkfifo, wait_within, write_file};
use surma_agent_io::{Owners, Paths, read_host_id};
use surma_host_id::{Created, create};

const ID_A: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x46, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const TEXT_A: &str = "00112233-4455-4677-8899-aabbccddeeff\n";
const ID_B: [u8; 16] = [
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x46, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
];
const TEXT_B: &str = "10213243-5465-4687-98a9-bacbdcedfe0f\n";
const ID_C: [u8; 16] = [
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x49, 0x68, 0x87, 0x76, 0x65, 0x54, 0x43, 0x32, 0x21, 0x10,
];
const TEXT_C: &str = "0f1e2d3c-4b5a-4968-8776-655443322110\n";
const ID_D: [u8; 16] = [
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x46, 0x97, 0xb8, 0x87, 0x79, 0x6a, 0x5b, 0x4c, 0x3d, 0x2e,
];
const TEXT_D: &str = "f0e1d2c3-b4a5-4697-b887-796a5b4c3d2e\n";

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A directory `identity` of mode 0750 in a temporary directory.
struct Layout {
    dir: TempDir,
}

impl Layout {
    fn new(label: &str) -> Layout {
        let layout = Layout {
            dir: TempDir::new(label),
        };
        make_dir(&layout.identity(), 0o750);
        layout
    }

    fn identity(&self) -> PathBuf {
        self.dir.path().join("identity")
    }

    fn host_id(&self) -> PathBuf {
        self.identity().join("host-id")
    }

    fn leftover(&self) -> PathBuf {
        self.identity().join(".host-id.new")
    }

    /// A path outside `identity`, on the same file system.
    fn elsewhere(&self) -> PathBuf {
        self.dir.path().join("elsewhere")
    }
}

/// What must stay the same for a name to be unchanged. `mode` holds the type
/// bits too.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    ino: u64,
    mode: u32,
    content: Vec<u8>,
}

fn entry(path: &Path) -> Entry {
    let meta = std::fs::symlink_metadata(path).unwrap();
    // A FIFO is not opened: that would wait for a writer.
    let content = if meta.is_file() {
        std::fs::read(path).unwrap()
    } else if meta.file_type().is_symlink() {
        std::fs::read_link(path)
            .unwrap()
            .into_os_string()
            .into_vec()
    } else if meta.is_dir() {
        names(path).join("\n").into_bytes()
    } else {
        Vec::new()
    };
    Entry {
        ino: meta.ino(),
        mode: meta.mode(),
        content,
    }
}

/// The names in a directory, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn absent(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => false,
        Err(e) => {
            assert_eq!(e.kind(), ErrorKind::NotFound, "{path:?}: {e}");
            true
        }
    }
}

/// A regular file of mode 0640 with one link and exactly `text`.
fn assert_new_file(path: &Path, text: &str) {
    let meta = std::fs::symlink_metadata(path).unwrap();
    assert!(meta.is_file(), "{path:?} is no regular file");
    assert_eq!(meta.mode() & 0o7777, 0o640, "mode of {path:?}");
    assert_eq!(meta.nlink(), 1, "links of {path:?}");
    assert_eq!(std::fs::read(path).unwrap(), text.as_bytes());
}

/// `create` in a thread of its own, so that an implementation that blocks
/// fails the test after 5 s instead of hanging it.
fn create_within(identity: &Path, id: [u8; 16]) -> std::io::Result<Created> {
    let identity = identity.to_path_buf();
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        let _ = sender.send(create(&identity, &id));
    });
    match receiver.recv_timeout(Duration::from_secs(5)) {
        Ok(got) => got,
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("create did not return in 5 s"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(thread.join().unwrap_err())
        }
    }
}

#[test]
fn a_new_host_id() {
    let _serial = serial();
    let l = Layout::new("new");

    assert_eq!(create_within(&l.identity(), ID_A).unwrap(), Created::New);

    assert_new_file(&l.host_id(), TEXT_A);
    assert_eq!(names(&l.identity()), ["host-id"]);

    // The services' own reader accepts it (D8 and ADR 0004 D4).
    let me = l.dir.uid();
    let paths = Paths {
        config_dir: l.dir.path().to_path_buf(),
        state_dir: l.dir.path().join("var"),
    };
    let gid = std::fs::metadata(l.dir.path()).unwrap().gid();
    let owners = Owners {
        config_uid: me,
        state_uid: me,
        own_gid: gid,
        shared_gid: gid,
    };
    assert_eq!(read_host_id(&paths, &owners), Ok(ID_A));
}

const UMASK_DIR: &str = "SURMA_HOST_ID_UMASK_DIR";

/// The mode is set explicitly (D8 step 5), so the umask does not take the
/// group's read access away. The umask belongs to the whole process, so the
/// test starts itself again under `umask 077`.
#[test]
fn the_mode_is_0640_also_under_umask_077() {
    let _serial = serial();

    if let Some(identity) = std::env::var_os(UMASK_DIR) {
        // The child. The probe shows the parent that the umask was in force.
        let identity = PathBuf::from(identity);
        std::fs::write(identity.parent().unwrap().join("probe"), b"x").unwrap();
        assert_eq!(create_within(&identity, ID_A).unwrap(), Created::New);
        return;
    }

    let l = Layout::new("umask");
    let child = Command::new("sh")
        .arg("-c")
        .arg("umask 077 && exec \"$0\" \"$@\"")
        .arg(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("the_mode_is_0640_also_under_umask_077")
        .env(UMASK_DIR, l.identity())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut child = Guard(child);
    let status = wait_within(&mut child, "the test under umask 077");
    assert!(status.success(), "{status}");

    let probe = std::fs::metadata(l.dir.path().join("probe")).unwrap();
    assert_eq!(probe.mode() & 0o7777, 0o600, "the umask was not 077");
    assert_new_file(&l.host_id(), TEXT_A);
}

/// A name, and what makes `host-id` that kind of thing.
type Case = (&'static str, fn(&Path));

/// D8 steps 1 and 4: the name exists, whatever it is. Nothing changes, a
/// leftover included.
#[test]
fn an_existing_name_is_left_alone() {
    let _serial = serial();

    let cases: [Case; 7] = [
        ("other-id", |p| write_file(p, TEXT_B.as_bytes(), 0o640)),
        ("malformed", |p| write_file(p, b"not a host ID\n", 0o640)),
        ("empty", |p| write_file(p, b"", 0o640)),
        ("mode-0666", |p| write_file(p, TEXT_B.as_bytes(), 0o666)),
        ("directory", |p| make_dir(p, 0o750)),
        ("dangling", |p| symlink("../target", p).unwrap()),
        ("fifo", mkfifo),
    ];

    for (case, make) in cases {
        for with_leftover in [false, true] {
            let what = format!("{case}, leftover {with_leftover}");
            let l = Layout::new(case);
            make(&l.host_id());
            let mut expected = vec!["host-id"];
            if with_leftover {
                write_file(&l.leftover(), b"left over", 0o600);
                expected.insert(0, ".host-id.new");
            }
            let host_id = entry(&l.host_id());
            let leftover = with_leftover.then(|| entry(&l.leftover()));

            let got = create_within(&l.identity(), ID_A);

            assert_eq!(got.expect(&what), Created::Existed, "{what}");
            assert_eq!(entry(&l.host_id()), host_id, "{what}");
            let after = with_leftover.then(|| entry(&l.leftover()));
            assert_eq!(after, leftover, "{what}");
            assert_eq!(names(&l.identity()), expected, "{what}");
            // The dangling symlink's target.
            assert!(absent(&l.dir.path().join("target")), "{what}");
        }
    }
}

/// D8 step 5: the leftover is removed and the file created anew, not
/// overwritten.
#[test]
fn a_leftover_that_is_a_separate_file() {
    let _serial = serial();
    let l = Layout::new("leftover");
    let old = [b'x'; 100];
    write_file(&l.leftover(), &old, 0o640);
    let mut held = File::open(l.leftover()).unwrap();

    assert_eq!(create_within(&l.identity(), ID_A).unwrap(), Created::New);

    assert_eq!(TEXT_A.len(), 37);
    assert_new_file(&l.host_id(), TEXT_A);
    assert_eq!(names(&l.identity()), ["host-id"]);
    let mut kept = Vec::new();
    held.read_to_end(&mut kept).unwrap();
    assert_eq!(kept, old);
}

#[test]
fn a_leftover_that_is_a_symlink_is_not_followed() {
    let _serial = serial();
    let l = Layout::new("leftover-symlink");
    write_file(&l.elsewhere(), b"another file\n", 0o600);
    symlink(l.elsewhere(), l.leftover()).unwrap();
    let other = entry(&l.elsewhere());

    assert_eq!(create_within(&l.identity(), ID_A).unwrap(), Created::New);

    assert_eq!(entry(&l.elsewhere()), other);
    assert_new_file(&l.host_id(), TEXT_A);
    assert_eq!(names(&l.identity()), ["host-id"]);
}

#[test]
fn a_leftover_that_is_a_hard_link_is_not_written_to() {
    let _serial = serial();
    let l = Layout::new("leftover-hardlink");
    write_file(&l.elsewhere(), b"another file\n", 0o600);
    std::fs::hard_link(l.elsewhere(), l.leftover()).unwrap();
    let other = entry(&l.elsewhere());

    assert_eq!(create_within(&l.identity(), ID_A).unwrap(), Created::New);

    assert_eq!(entry(&l.elsewhere()), other);
    assert_new_file(&l.host_id(), TEXT_A);
    assert_eq!(names(&l.identity()), ["host-id"]);
}

/// A crash between D8 steps 6 and 7 leaves both names on one file. Then a
/// reset removes `host-id` only.
#[test]
fn a_leftover_that_is_a_second_name_of_the_host_id() {
    let _serial = serial();
    let l = Layout::new("after-crash");
    write_file(&l.host_id(), TEXT_A.as_bytes(), 0o640);
    std::fs::hard_link(l.host_id(), l.leftover()).unwrap();
    let before = entry(&l.host_id());

    assert_eq!(
        create_within(&l.identity(), ID_B).unwrap(),
        Created::Existed
    );

    assert_eq!(entry(&l.host_id()), before);
    assert_eq!(entry(&l.leftover()), before);
    assert_eq!(names(&l.identity()), [".host-id.new", "host-id"]);

    std::fs::remove_file(l.host_id()).unwrap();
    let mut held = File::open(l.leftover()).unwrap();

    assert_eq!(create_within(&l.identity(), ID_B).unwrap(), Created::New);

    assert_new_file(&l.host_id(), TEXT_B);
    assert_eq!(names(&l.identity()), ["host-id"]);
    // The old file was unlinked, not written over.
    let mut kept = Vec::new();
    held.read_to_end(&mut kept).unwrap();
    assert_eq!(kept, TEXT_A.as_bytes());
}

#[test]
fn a_leftover_that_is_a_directory_is_an_error() {
    let _serial = serial();
    let l = Layout::new("leftover-dir");
    make_dir(&l.leftover(), 0o750);

    let got = create_within(&l.identity(), ID_A);

    assert!(got.is_err(), "{got:?}");
    assert!(absent(&l.host_id()));
}

#[test]
fn a_directory_that_cannot_be_written() {
    let _serial = serial();
    let l = Layout::new("read-only");
    assert_ne!(
        l.dir.uid(),
        0,
        "this test proves nothing as root, which may write a directory of mode 0550; \
         run it as an ordinary user"
    );
    chmod(&l.identity(), 0o550);

    let got = create_within(&l.identity(), ID_A);
    // So that the directory can be removed.
    chmod(&l.identity(), 0o750);

    assert_eq!(got.unwrap_err().raw_os_error(), Some(13));
    assert!(absent(&l.host_id()));
}

#[test]
fn a_missing_directory() {
    let _serial = serial();
    let l = Layout::new("no-dir");
    std::fs::remove_dir(l.identity()).unwrap();

    let got = create_within(&l.identity(), ID_A);

    assert_eq!(got.unwrap_err().raw_os_error(), Some(2));
    assert!(absent(&l.identity()));
}

/// The lock is taken without waiting: errno 11 is `EWOULDBLOCK`.
#[test]
fn a_locked_directory() {
    let _serial = serial();
    let l = Layout::new("locked");
    write_file(&l.leftover(), b"left over", 0o600);
    let leftover = entry(&l.leftover());
    let lock = File::open(l.identity()).unwrap();
    lock.try_lock().unwrap();

    let got = create_within(&l.identity(), ID_A);

    assert_eq!(got.unwrap_err().raw_os_error(), Some(11));
    assert_eq!(entry(&l.leftover()), leftover);
    assert_eq!(names(&l.identity()), [".host-id.new"]);

    lock.unlock().unwrap();
    drop(lock);

    assert_eq!(create_within(&l.identity(), ID_A).unwrap(), Created::New);
    assert_new_file(&l.host_id(), TEXT_A);
    assert_eq!(names(&l.identity()), ["host-id"]);
}

#[test]
fn several_at_once() {
    let _serial = serial();
    let ids = [
        (ID_A, TEXT_A),
        (ID_B, TEXT_B),
        (ID_C, TEXT_C),
        (ID_D, TEXT_D),
    ];

    for round in 0..20 {
        let l = Layout::new("at-once");
        let barrier = Arc::new(Barrier::new(ids.len()));
        let (sender, receiver) = mpsc::channel();
        for (i, (id, _)) in ids.iter().enumerate() {
            let (identity, id) = (l.identity(), *id);
            let (barrier, sender) = (Arc::clone(&barrier), sender.clone());
            thread::spawn(move || {
                barrier.wait();
                let _ = sender.send((i, create(&identity, &id)));
            });
        }
        drop(sender);

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut winners = Vec::new();
        for _ in 0..ids.len() {
            let left = deadline.saturating_duration_since(Instant::now());
            let (i, got) = receiver
                .recv_timeout(left)
                .unwrap_or_else(|e| panic!("round {round}: a thread gave no result: {e}"));
            match got {
                Ok(Created::New) => winners.push(i),
                Ok(Created::Existed) => {}
                Err(e) => assert_eq!(e.raw_os_error(), Some(11), "round {round}: {e}"),
            }
        }

        assert_eq!(winners.len(), 1, "round {round}: New for {winners:?}");
        assert_new_file(&l.host_id(), ids[winners[0]].1);
        assert_eq!(names(&l.identity()), ["host-id"], "round {round}");
    }
}
