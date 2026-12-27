//! The built program `surma-host-id`, run as its unit runs it: UID 0, GID
//! 64997 and no capability (ADR 0005 D2, D7, D8 and "Test plan", whole
//! programs; step 5 of issue #29; spec §9, owner, group and mode). Some cases
//! instead start it with GID 0, still without a capability, to show that it
//! refuses that GID and that the arguments are judged first.
//!
//! The tests run as root. They create `/etc/surma` and remove it again, so
//! they run one at a time, and they fail without touching anything if it
//! exists. Without `CAP_DAC_OVERRIDE` the program passes permission checks
//! only as the owner or through its group.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::{File, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use surma_agent_core::parse_host_id;

const CONFIG_DIR: &str = "/etc/surma";
const IDENTITY_DIR: &str = "/etc/surma/identity";
const HOST_ID: &str = "/etc/surma/identity/host-id";
const LEFTOVER: &str = "/etc/surma/identity/.host-id.new";

/// The group `surma` of these tests (D2).
const SURMA_GID: u32 = 64_997;
/// A user that is neither root nor anything the program runs as.
const OTHER_UID: u32 = 64_999;
/// A group that the program is not in.
const OTHER_GID: u32 = 64_999;

const PATH_VARIABLE: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const RUN_LIMIT: Duration = Duration::from_secs(10);

static LOCK: Mutex<()> = Mutex::new(());
static COUNTER: AtomicUsize = AtomicUsize::new(0);

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// A unique directory of mode 0755 under the system temporary directory,
/// removed when it is dropped.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> TempDir {
        // `create_dir`, not `create_dir_all`: an existing path is an error, so
        // `Drop` only ever deletes a directory this test created.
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
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => panic!("cannot create {path:?}: {e}"),
            }
        }
        panic!("no unused temporary directory name for {label} after 100 tries");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Sets the mode explicitly (the umask varies).
fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("cannot chmod {path:?}: {e}"));
}

fn set_owner(path: &Path, uid: u32, gid: u32) {
    chown(path, Some(uid), Some(gid)).unwrap_or_else(|e| panic!("cannot chown {path:?}: {e}"));
}

/// A directory root:64997 of mode 0750, as D2 has both of them.
fn surma_dir_settings(path: &Path) {
    set_owner(path, 0, SURMA_GID);
    chmod(path, 0o750);
}

/// The names in a directory, sorted.
fn names(dir: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Path, type and mode, owner, group, inode, and the content of a file or the
/// target of a symlink.
type Entry = (PathBuf, u32, u32, u32, u64, Vec<u8>);

/// `path` and everything below it. No symlink is followed.
fn snapshot(path: &Path, into: &mut Vec<Entry>) {
    let meta = std::fs::symlink_metadata(path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let kind = meta.file_type();
    let content = if kind.is_symlink() {
        std::fs::read_link(path)
            .unwrap()
            .into_os_string()
            .into_encoded_bytes()
    } else if kind.is_file() {
        std::fs::read(path).unwrap()
    } else {
        Vec::new()
    };
    into.push((
        path.to_path_buf(),
        meta.mode(),
        meta.uid(),
        meta.gid(),
        meta.ino(),
        content,
    ));
    if kind.is_dir() {
        let mut children: Vec<PathBuf> = std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        children.sort();
        for child in children {
            snapshot(&child, into);
        }
    }
}

// ---------------------------------------------------------------------------
// The environment
// ---------------------------------------------------------------------------

fn status_field<'a>(status: &'a str, name: &str) -> &'a str {
    status
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .unwrap_or_else(|| panic!("no {name} in:\n{status}"))
        .trim()
}

fn require_root() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let effective = status_field(&status, "Uid").split_whitespace().nth(1);
    assert_eq!(
        effective,
        Some("0"),
        "whole_program_ tests must run as root in a private network namespace"
    );
}

struct Environment {
    /// Whether this environment made `/etc/surma`.
    made: bool,
    temp: Option<TempDir>,
    // Last, so that the lock is released after everything is removed.
    _guard: MutexGuard<'static, ()>,
}

impl Drop for Environment {
    fn drop(&mut self) {
        // Every process has ended or been killed inside `run_command_with_gid`.
        if self.made {
            let _ = std::fs::remove_dir_all(CONFIG_DIR);
        }
    }
}

impl Environment {
    fn new() -> Environment {
        require_root();
        let guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        match std::fs::symlink_metadata(CONFIG_DIR) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            other => panic!(
                "{CONFIG_DIR} exists or cannot be looked at ({other:?}): these tests create \
                 and remove it, and touch nothing that is there"
            ),
        }
        let mut env = Environment {
            made: false,
            temp: None,
            _guard: guard,
        };
        std::fs::create_dir(CONFIG_DIR)
            .unwrap_or_else(|e| panic!("cannot create {CONFIG_DIR}: {e}"));
        env.made = true;
        surma_dir_settings(Path::new(CONFIG_DIR));
        std::fs::create_dir(IDENTITY_DIR)
            .unwrap_or_else(|e| panic!("cannot create {IDENTITY_DIR}: {e}"));
        surma_dir_settings(Path::new(IDENTITY_DIR));

        // Without capabilities, UID 0 cannot enter the runner's home.
        let temp = TempDir::new("whole");
        let program = temp.path.join("surma-host-id");
        std::fs::copy(env!("CARGO_BIN_EXE_surma-host-id"), &program).unwrap();
        chmod(&program, 0o755);
        env.temp = Some(temp);
        env
    }

    fn temp(&self) -> &Path {
        &self.temp.as_ref().unwrap().path
    }

    /// Runs `program` with `args` as the unit runs `surma-host-id`, but with a
    /// umask of 077, so that the program has to set its modes itself. Gives
    /// the exit code and everything written to standard output and error.
    fn run_command(&self, program: &Path, args: &[&str]) -> (Option<i32>, String) {
        self.run_command_with_gid(SURMA_GID, program, args)
    }

    /// As `run_command`, with the GID `gid`.
    fn run_command_with_gid(
        &self,
        gid: u32,
        program: &Path,
        args: &[&str],
    ) -> (Option<i32>, String) {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let output = self.temp().join(format!("output-{n}.log"));
        let file = File::create(&output).unwrap();
        let mut child = Command::new("setpriv")
            .env_clear()
            .env("PATH", PATH_VARIABLE)
            .arg(format!("--regid={gid}"))
            .args([
                "--clear-groups",
                "--no-new-privs",
                "--bounding-set=-all",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--",
                "sh",
                "-c",
                r#"umask 077 && exec "$0" "$@""#,
            ])
            .arg(program)
            .args(args)
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(file.try_clone().unwrap())
            .stderr(file)
            .spawn()
            .expect("setpriv must be installed");

        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() >= RUN_LIMIT {
                let _ = child.kill();
                let _ = child.wait();
                let log = std::fs::read_to_string(&output).unwrap_or_default();
                panic!("{program:?} did not end within 10 s; its output:\n{log}");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let log = String::from_utf8_lossy(&std::fs::read(&output).unwrap()).into_owned();
        (status.code(), log)
    }

    fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        self.run_command(&self.temp().join("surma-host-id"), args)
    }

    /// As `run`, with the GID `gid`.
    fn run_with_gid(&self, gid: u32, args: &[&str]) -> (Option<i32>, String) {
        self.run_command_with_gid(gid, &self.temp().join("surma-host-id"), args)
    }
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

/// `host-id` as D2 and D8 have it, and nothing beside it. Gives its content
/// and its inode.
fn created_host_id() -> (Vec<u8>, u64) {
    let meta = std::fs::symlink_metadata(HOST_ID).expect("host-id");
    assert!(meta.file_type().is_file(), "not a regular file");
    assert_eq!(meta.uid(), 0, "owner");
    assert_eq!(meta.gid(), SURMA_GID, "group");
    assert_eq!(meta.mode() & 0o7777, 0o640, "mode");
    assert_eq!(meta.nlink(), 1, "links");

    let content = std::fs::read(HOST_ID).unwrap();
    assert_eq!(content.len(), 37, "{content:?}");
    assert_eq!(content.last(), Some(&b'\n'), "{content:?}");
    assert!(
        !content.iter().any(u8::is_ascii_uppercase),
        "not lowercase: {content:?}"
    );
    let id = parse_host_id(&content).unwrap_or_else(|| panic!("not a host ID: {content:?}"));
    assert_eq!(id[6] >> 4, 4, "not version 4: {content:?}");
    assert_eq!(id[8] >> 6, 0b10, "not the RFC 9562 variant: {content:?}");

    assert_eq!(names(IDENTITY_DIR), ["host-id"]);
    assert_eq!(names(CONFIG_DIR), ["identity"]);
    (content, meta.ino())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_host_id_is_created_once() {
    let env = Environment::new();

    // The control: what the program is started with.
    let (code, status) = env.run_command(Path::new("cat"), &["/proc/self/status"]);
    assert_eq!(code, Some(0), "{status}");
    let uids: Vec<&str> = status_field(&status, "Uid").split_whitespace().collect();
    assert_eq!(uids, ["0"; 4]);
    let gids: Vec<&str> = status_field(&status, "Gid").split_whitespace().collect();
    assert_eq!(gids, ["64997"; 4]);
    assert_eq!(status_field(&status, "Groups"), "");
    assert_eq!(status_field(&status, "NoNewPrivs"), "1");
    for set in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        assert_eq!(status_field(&status, set), "0000000000000000", "{set}");
    }

    // The first run creates the ID.
    let (code, log) = env.run(&[]);
    assert_eq!(code, Some(0), "the output:\n{log}");
    assert_eq!(log, "<5>host_id_created\n");
    let (first, inode) = created_host_id();

    // The second keeps it.
    let (code, log) = env.run(&[]);
    assert_eq!(code, Some(0), "the output:\n{log}");
    assert_eq!(log, "<5>host_id_exists\n");
    assert_eq!(created_host_id(), (first.clone(), inode));

    // A crash between the link and the removal of the temporary name, then a
    // reset that removes `host-id`.
    std::fs::hard_link(HOST_ID, LEFTOVER).unwrap();
    std::fs::remove_file(HOST_ID).unwrap();
    let (code, log) = env.run(&[]);
    assert_eq!(code, Some(0), "the output:\n{log}");
    assert_eq!(log, "<5>host_id_created\n");
    let (third, _) = created_host_id();
    assert_ne!(third, first, "the old ID came back");
}

struct Case {
    what: &'static str,
    prepare: fn(&Environment),
    /// The GID the program is started with.
    gid: u32,
    args: &'static [&'static str],
    code: i32,
    /// Everything the program writes.
    output: &'static str,
}

/// Where the cases that use a symlink point it, in the temporary directory.
const TARGET: &str = "target";

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_host_id_refuses_or_leaves() {
    let cases = [
        Case {
            what: "a malformed host-id of another owner",
            prepare: |_| {
                std::fs::write(HOST_ID, b"not a host ID\n").unwrap();
                set_owner(Path::new(HOST_ID), OTHER_UID, SURMA_GID);
                chmod(Path::new(HOST_ID), 0o666);
            },
            gid: SURMA_GID,
            args: &[],
            code: 0,
            output: "<5>host_id_exists\n",
        },
        Case {
            what: "host-id a dangling symlink",
            prepare: |env| symlink(env.temp().join(TARGET), HOST_ID).unwrap(),
            gid: SURMA_GID,
            args: &[],
            code: 0,
            output: "<5>host_id_exists\n",
        },
        Case {
            what: "identity missing",
            prepare: |_| std::fs::remove_dir(IDENTITY_DIR).unwrap(),
            gid: SURMA_GID,
            args: &[],
            code: 14,
            output: concat!(
                "<3>input_error file=identity kind=missing line=0 errno=0\n",
                "<3>host_id_not_created errno=2\n",
                "<2>exit name=HostIdFailed code=14\n"
            ),
        },
        Case {
            what: "identity a symlink to a good directory",
            prepare: |env| {
                let target = env.temp().join(TARGET);
                std::fs::create_dir(&target).unwrap();
                surma_dir_settings(&target);
                std::fs::remove_dir(IDENTITY_DIR).unwrap();
                symlink(&target, IDENTITY_DIR).unwrap();
            },
            gid: SURMA_GID,
            args: &[],
            code: 14,
            output: concat!(
                "<3>input_error file=identity kind=symlink line=0 errno=0\n",
                "<3>host_id_not_created errno=0\n",
                "<2>exit name=HostIdFailed code=14\n"
            ),
        },
        Case {
            what: "identity writable by its group",
            prepare: |_| chmod(Path::new(IDENTITY_DIR), 0o770),
            gid: SURMA_GID,
            args: &[],
            code: 14,
            output: concat!(
                "<3>wrong_permissions path=/etc/surma/identity owner=0 group=64997 mode=0770 ",
                "expected_owner=0 expected_group=64997 expected_mode=0750\n",
                "<3>input_error file=identity kind=mode line=0 errno=0\n",
                "<3>host_id_not_created errno=0\n",
                "<2>exit name=HostIdFailed code=14\n"
            ),
        },
        Case {
            what: "identity of the group root",
            prepare: |_| set_owner(Path::new(IDENTITY_DIR), 0, 0),
            gid: SURMA_GID,
            args: &[],
            code: 14,
            output: concat!(
                "<3>wrong_permissions path=/etc/surma/identity owner=0 group=0 mode=0750 ",
                "expected_owner=0 expected_group=64997 expected_mode=0750\n",
                "<3>input_error file=identity kind=group line=0 errno=0\n",
                "<3>host_id_not_created errno=0\n",
                "<2>exit name=HostIdFailed code=14\n"
            ),
        },
        Case {
            what: "/etc/surma of another owner",
            // The group stays, so that the program can still enter it.
            prepare: |_| set_owner(Path::new(CONFIG_DIR), OTHER_UID, SURMA_GID),
            gid: SURMA_GID,
            args: &[],
            code: 14,
            output: concat!(
                "<3>wrong_permissions path=/etc/surma owner=64999 group=64997 mode=0750 ",
                "expected_owner=0 expected_group=64997 expected_mode=0750\n",
                "<3>input_error file=config_dir kind=owner line=0 errno=0\n",
                "<3>host_id_not_created errno=0\n",
                "<2>exit name=HostIdFailed code=14\n"
            ),
        },
        Case {
            what: "/etc/surma of mode 0755",
            prepare: |_| chmod(Path::new(CONFIG_DIR), 0o755),
            gid: SURMA_GID,
            args: &[],
            code: 14,
            output: concat!(
                "<3>wrong_permissions path=/etc/surma owner=0 group=64997 mode=0755 ",
                "expected_owner=0 expected_group=64997 expected_mode=0750\n",
                "<3>input_error file=config_dir kind=mode line=0 errno=0\n",
                "<3>host_id_not_created errno=0\n",
                "<2>exit name=HostIdFailed code=14\n"
            ),
        },
        // A stricter mode than D2's passes the check, so there is no
        // `input_error`: only the creation fails.
        Case {
            what: "identity not writable",
            prepare: |_| chmod(Path::new(IDENTITY_DIR), 0o550),
            gid: SURMA_GID,
            args: &[],
            code: 14,
            output: "<3>host_id_not_created errno=13\n<2>exit name=HostIdFailed code=14\n",
        },
        // D8 step 1: the name is looked for before the directories are checked.
        Case {
            what: "host-id in an identity writable by its group",
            prepare: |_| {
                std::fs::write(HOST_ID, b"00112233-4455-4677-8899-aabbccddeeff\n").unwrap();
                set_owner(Path::new(HOST_ID), 0, SURMA_GID);
                chmod(Path::new(HOST_ID), 0o640);
                chmod(Path::new(IDENTITY_DIR), 0o770);
            },
            gid: SURMA_GID,
            args: &[],
            code: 0,
            output: "<5>host_id_exists\n",
        },
        // D8 step 1: only "does not exist" counts as missing. Here looking for
        // the name gives EACCES. D8 step 2: the directories are checked all the
        // same, and the errno stays that of the look.
        Case {
            what: "identity that cannot be entered",
            prepare: |_| set_owner(Path::new(IDENTITY_DIR), OTHER_UID, OTHER_GID),
            gid: SURMA_GID,
            args: &[],
            code: 14,
            output: concat!(
                "<3>wrong_permissions path=/etc/surma/identity owner=64999 group=64999 ",
                "mode=0750 expected_owner=0 expected_group=64997 expected_mode=0750\n",
                "<3>input_error file=identity kind=owner line=0 errno=0\n",
                "<3>host_id_not_created errno=13\n",
                "<2>exit name=HostIdFailed code=14\n"
            ),
        },
        // D7: started by hand as root without the group `surma`.
        Case {
            what: "GID 0",
            prepare: |_| {},
            gid: 0,
            args: &[],
            code: 10,
            output: "<3>group_unexpected gid=0\n<2>exit name=Environment code=10\n",
        },
        // D8: the GID is judged before the name is looked for.
        Case {
            what: "GID 0 while host-id exists",
            prepare: |_| {
                std::fs::write(HOST_ID, b"00112233-4455-4677-8899-aabbccddeeff\n").unwrap();
                set_owner(Path::new(HOST_ID), 0, SURMA_GID);
                chmod(Path::new(HOST_ID), 0o640);
            },
            gid: 0,
            args: &[],
            code: 10,
            output: "<3>group_unexpected gid=0\n<2>exit name=Environment code=10\n",
        },
        Case {
            what: "one argument",
            prepare: |_| {},
            gid: SURMA_GID,
            args: &["x"],
            code: 2,
            output: "<2>exit name=Usage code=2\n",
        },
        // "Public interfaces", `surma-host-id`: the arguments come before the
        // GID.
        Case {
            what: "one argument and GID 0",
            prepare: |_| {},
            gid: 0,
            args: &["x"],
            code: 2,
            output: "<2>exit name=Usage code=2\n",
        },
        // "Public interfaces": only the first fault of the two directories is
        // logged, and `/etc/surma` comes first (D8 step 2).
        Case {
            what: "both directories faulty",
            prepare: |_| {
                chmod(Path::new(CONFIG_DIR), 0o755);
                chmod(Path::new(IDENTITY_DIR), 0o770);
            },
            gid: SURMA_GID,
            args: &[],
            code: 14,
            output: concat!(
                "<3>wrong_permissions path=/etc/surma owner=0 group=64997 mode=0755 ",
                "expected_owner=0 expected_group=64997 expected_mode=0750\n",
                "<3>input_error file=config_dir kind=mode line=0 errno=0\n",
                "<3>host_id_not_created errno=0\n",
                "<2>exit name=HostIdFailed code=14\n"
            ),
        },
        // D2: the group must have search permission. The program owns the
        // directory, so it can look for the name; D7 then gives errno 0.
        Case {
            what: "identity closed to its group",
            prepare: |_| chmod(Path::new(IDENTITY_DIR), 0o700),
            gid: SURMA_GID,
            args: &[],
            code: 14,
            output: concat!(
                "<3>wrong_permissions path=/etc/surma/identity owner=0 group=64997 mode=0700 ",
                "expected_owner=0 expected_group=64997 expected_mode=0750\n",
                "<3>input_error file=identity kind=mode line=0 errno=0\n",
                "<3>host_id_not_created errno=0\n",
                "<2>exit name=HostIdFailed code=14\n"
            ),
        },
    ];

    for case in cases {
        let env = Environment::new();
        (case.prepare)(&env);

        let target = env.temp().join(TARGET);
        let look = || {
            let mut entries = Vec::new();
            snapshot(Path::new(CONFIG_DIR), &mut entries);
            // Absent for a dangling symlink, and it must stay so.
            if std::fs::symlink_metadata(&target).is_ok() {
                snapshot(&target, &mut entries);
            }
            entries
        };
        let before = look();

        let (code, log) = env.run_with_gid(case.gid, case.args);
        assert_eq!(code, Some(case.code), "{}; the output:\n{log}", case.what);
        assert_eq!(log, case.output, "{}", case.what);
        assert_eq!(look(), before, "{}: something changed", case.what);
    }
}
