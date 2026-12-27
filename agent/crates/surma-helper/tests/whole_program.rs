//! The built program `surma-helper` with its own user and privileges (ADR
//! 0005 D2, D4, D6, D7, D8, U17, "Public interfaces" and "Test plan", whole
//! programs, step 3 of issue #29; ADR 0004 D4, D9, D10; spec §4, §9, §25, §35,
//! §44).
//!
//! Every test runs as root in a private network namespace and starts the
//! program with `setpriv`: the Helper as UID and GID 64998, with one further
//! group, 64997, and exactly `CAP_NET_ADMIN`, and a client, this test
//! executable again, as UID 64999 with no capability. What the tests put in
//! `/etc/surma` belongs to root, with the groups and modes of D2, where 64997
//! stands for `surma` and 64998 for `surma-helper`. The tests share
//! `/etc/surma` and `/run/surma`, so they run one at a time
//! (`--test-threads=1`).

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

use std::cell::Cell;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, chown};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::MutexGuard;
use std::time::{Duration, Instant};

use common::{
    Agent, TempDir, chmod, connect_to, hex_of, listening_socket, saved_minimal, setup, vector_key,
    wait_for_end, write_file,
};
use surma_agent_core::{Answer, Client, Phase};
use surma_agent_io::{Channel, Clock};
use surma_ipc::Operation;

const HELPER_UID: u32 = 64_998;
const AGENT_UID: u32 = 64_999;
/// The group that stands for `surma`.
const SHARED_GID: u32 = 64_997;
/// The Helper's own group, `surma-helper`.
const HELPER_GID: u32 = HELPER_UID;

const CONFIG_DIR: &str = "/etc/surma";
const RUN_DIR: &str = "/run/surma";
const SOCKET: &str = "/run/surma/helper.sock";

/// As in the tests of `read_helper_inputs` in
/// `agent/crates/surma-helper/tests/inputs.rs`.
const SURMA_CONF: &str = "[controller]\naddresses = 10.46.10.5, 2001:db8:46:10::5\n\
                          stream_port = 9443\nenrollment_port = 9444\n";
const HOST_ID_TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff\n";
const HELPER_CONF: &str = "[timers]\nboot_wait_limit = 60\n";
/// The smallest limit there is (ADR 0005 D6).
const SHORT_WAIT_CONF: &str = "[timers]\nboot_wait_limit = 10\n";
const FAILSAFE_CONF: &str = "[failsafe]\nallow_ssh_from = 10.46.99.0/24\n";

/// Read only by this file: set for the process that plays the client.
const CLIENT_VARIABLE: &str = "SURMA_WHOLE_PROGRAM_CLIENT";
const CLIENT_MARKER: &str = "surma-whole-program-client-is-steady";

const PATH_VARIABLE: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const WAIT_LIMIT: Duration = Duration::from_secs(10);

const BOUNDING: &str = "--bounding-set=-all,+net_admin";
const BOUNDING_ONE_MORE: &str = "--bounding-set=-all,+net_admin,+net_raw";
/// As systemd sets them: the service's own group and one more (ADR 0005 D7,
/// "The user and the groups").
const GROUPS: &str = "--groups=64998,64997";

// ---------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------

/// A started process and the file its output goes to. Ended when dropped.
struct Proc {
    child: Child,
    output: PathBuf,
}

impl Proc {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.output).unwrap_or_default()
    }

    /// Waits at most 10 s for a complete line that `matches`, and fails at
    /// once with the whole log if the process has ended without it.
    fn wait_for(&mut self, what: &str, matches: impl Fn(&str) -> bool) -> String {
        self.wait_for_within(WAIT_LIMIT, what, matches)
    }

    /// As `wait_for`, with a limit of the caller's.
    fn wait_for_within(
        &mut self,
        limit: Duration,
        what: &str,
        matches: impl Fn(&str) -> bool,
    ) -> String {
        let start = Instant::now();
        loop {
            // Asked before the log is read: a process that had ended by now
            // has written all it ever will.
            let ended = self.child.try_wait().unwrap();
            let log = self.log();
            let found = log
                .split_inclusive('\n')
                .filter_map(|line| line.strip_suffix('\n'))
                .find(|line| matches(line));
            if let Some(line) = found {
                return line.to_string();
            }
            assert!(
                ended.is_none(),
                "the process ended ({ended:?}) without {what}; its log:\n{log}"
            );
            assert!(
                start.elapsed() < limit,
                "no {what} after {limit:?}; the log:\n{log}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for_line(&mut self, text: &str) -> String {
        self.wait_for(text, |line| line == text)
    }

    fn wait_for_prefix(&mut self, prefix: &str) -> String {
        self.wait_for(prefix, |line| line.starts_with(prefix))
    }

    fn wait_for_exit(&mut self) -> ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                start.elapsed() < WAIT_LIMIT,
                "the process did not end within 10 s; its log:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn assert_running(&mut self) {
        let ended = self.child.try_wait().unwrap();
        assert!(
            ended.is_none(),
            "the process ended ({ended:?}); its log:\n{}",
            self.log()
        );
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// How one Helper is started.
struct Start {
    change_user: bool,
    /// The GID and the `setpriv` group option. Without `change_user` neither
    /// is used, and the groups are cleared.
    gid: u32,
    groups: &'static str,
    /// Through `unshare`, so that the program's parent is outside its PID
    /// namespace.
    new_pid_namespace: bool,
    no_new_privs: bool,
    bounding: &'static str,
    /// `/dev/null` as standard input, not the listening socket.
    null_input: bool,
    notify_socket: Option<String>,
}

impl Start {
    fn correct() -> Start {
        Start {
            change_user: true,
            gid: HELPER_UID,
            groups: GROUPS,
            new_pid_namespace: false,
            no_new_privs: true,
            bounding: BOUNDING,
            null_input: false,
            notify_socket: None,
        }
    }
}

/// A fault in how the Helper is started, and the value that the
/// `privileges_unexpected` line must then report.
type PrivilegeCase = (fn(&mut Start), &'static str);

// ---------------------------------------------------------------------------
// The environment
// ---------------------------------------------------------------------------

struct Environment {
    /// The top directories this environment made, and nothing else.
    made: Vec<PathBuf>,
    temp: Option<TempDir>,
    listener: Option<OwnedFd>,
    starts: Cell<u32>,
    _guard: MutexGuard<'static, ()>,
}

impl Drop for Environment {
    fn drop(&mut self) {
        // The processes are `Proc` values, which every test declares after its
        // environment, so they have been killed and waited for by now.
        let _ = Command::new("nft").args(["flush", "ruleset"]).output();
        for dir in &self.made {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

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

/// A directory of mode 0750 whatever the umask, of root and the group `gid`.
fn new_dir(path: &Path, gid: u32) {
    std::fs::create_dir(path).unwrap_or_else(|e| panic!("cannot create {path:?}: {e}"));
    set_group(path, gid);
    chmod(path, 0o750);
}

/// A file of mode 0640, of root and the group `gid`.
fn install(path: &Path, bytes: &[u8], gid: u32) {
    write_file(path, bytes, 0o640);
    set_group(path, gid);
}

fn config_path(name: &str) -> PathBuf {
    Path::new(CONFIG_DIR).join(name)
}

fn give_to(path: &Path, uid: u32) {
    chown(path, Some(uid), Some(uid)).unwrap_or_else(|e| panic!("cannot chown {path:?}: {e}"));
}

/// Changes the owner and nothing else.
fn set_owner(path: &Path, uid: u32) {
    chown(path, Some(uid), None).unwrap_or_else(|e| panic!("cannot chown {path:?}: {e}"));
}

/// Changes the group and nothing else.
fn set_group(path: &Path, gid: u32) {
    chown(path, None, Some(gid)).unwrap_or_else(|e| panic!("cannot chgrp {path:?}: {e}"));
}

impl Environment {
    fn new() -> Environment {
        require_root();
        let mut env = Environment {
            made: Vec::new(),
            temp: None,
            listener: None,
            starts: Cell::new(0),
            _guard: setup(),
        };
        for dir in [CONFIG_DIR, RUN_DIR] {
            assert!(
                std::fs::symlink_metadata(dir).is_err(),
                "{dir} exists: these tests create and remove it, and touch nothing that is there"
            );
        }
        for dir in [CONFIG_DIR, RUN_DIR] {
            std::fs::create_dir(dir).unwrap_or_else(|e| panic!("cannot create {dir}: {e}"));
            env.made.push(PathBuf::from(dir));
            chmod(Path::new(dir), 0o755);
        }

        set_group(Path::new(CONFIG_DIR), SHARED_GID);
        chmod(Path::new(CONFIG_DIR), 0o750);
        new_dir(&config_path("ruleset-keys"), HELPER_GID);
        new_dir(&config_path("identity"), SHARED_GID);
        install(
            &config_path("surma.conf"),
            SURMA_CONF.as_bytes(),
            SHARED_GID,
        );
        let key = format!("{}\n", hex_of(&vector_key(1)));
        install(
            &config_path("ruleset-keys/1.pub"),
            key.as_bytes(),
            HELPER_GID,
        );
        install(
            &config_path("identity/host-id"),
            HOST_ID_TEXT.as_bytes(),
            SHARED_GID,
        );

        let temp = TempDir::new("whole");
        chmod(temp.path(), 0o755);
        let program = temp.path().join("surma-helper");
        std::fs::copy(env!("CARGO_BIN_EXE_surma-helper"), &program).unwrap();
        chmod(&program, 0o755);
        let client = temp.path().join("client");
        std::fs::copy(std::env::current_exe().unwrap(), &client).unwrap();
        chmod(&client, 0o755);
        env.temp = Some(temp);

        let socket = Path::new(SOCKET);
        env.listener = Some(listening_socket(socket));
        give_to(socket, AGENT_UID);
        chmod(socket, 0o600);
        env
    }

    fn temp(&self) -> &Path {
        self.temp.as_ref().unwrap().path()
    }

    fn spawn(&self, mut command: Command, name: &str, capture_stdout: bool) -> Proc {
        let n = self.starts.get();
        self.starts.set(n + 1);
        let output = self.temp().join(format!("{name}-{n}.log"));
        let file = File::create(&output).unwrap();
        if capture_stdout {
            command.stdout(file.try_clone().unwrap());
        } else {
            command.stdout(Stdio::null());
        }
        command.stderr(file).current_dir("/");
        let child = command.spawn().expect("setpriv must be installed");
        Proc { child, output }
    }

    fn start(&self, start: &Start) -> Proc {
        let mut command = if start.new_pid_namespace {
            let mut command = Command::new("unshare");
            command.args(["--pid", "--fork", "--", "setpriv"]);
            command
        } else {
            Command::new("setpriv")
        };
        command.env_clear().env("PATH", PATH_VARIABLE);
        if let Some(path) = &start.notify_socket {
            command.env("NOTIFY_SOCKET", path);
        }
        if start.change_user {
            command.arg(format!("--reuid={HELPER_UID}"));
            command.arg(format!("--regid={}", start.gid));
            command.arg(start.groups);
        } else {
            command.arg("--clear-groups");
        }
        if start.no_new_privs {
            command.arg("--no-new-privs");
        }
        command
            .arg(start.bounding)
            .arg("--inh-caps=-all,+net_admin")
            .arg("--ambient-caps=-all,+net_admin")
            .arg("--")
            .arg(self.temp().join("surma-helper"));
        if start.null_input {
            command.stdin(Stdio::null());
        } else {
            let listener = self.listener.as_ref().unwrap().try_clone().unwrap();
            command.stdin(Stdio::from(listener));
        }
        self.spawn(command, "helper", false)
    }

    /// This test executable again, as the Network Agent's user.
    fn start_client(&self, test: &str) -> Proc {
        let mut command = Command::new("setpriv");
        command
            .env_clear()
            .env("PATH", PATH_VARIABLE)
            .env(CLIENT_VARIABLE, "1")
            .arg(format!("--reuid={AGENT_UID}"))
            .arg(format!("--regid={AGENT_UID}"))
            .args([
                "--clear-groups",
                "--no-new-privs",
                "--bounding-set=-all",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--",
            ])
            .arg(self.temp().join("client"))
            .args(["--exact", test, "--ignored", "--nocapture"])
            .stdin(Stdio::null());
        self.spawn(command, "client", true)
    }
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

/// A start that must fail with `code`; the last line is the exit line (ADR
/// 0004 D9, D10). Returns the whole log.
fn failed_start(env: &Environment, start: &Start, name: &str, code: i32) -> String {
    let mut helper = env.start(start);
    let status = helper.wait_for_exit();
    let log = helper.log();
    assert_eq!(status.code(), Some(code), "{status:?}; the log:\n{log}");
    let exit_line = format!("<2>exit name={name} code={code}");
    assert_eq!(
        log.lines().last(),
        Some(exit_line.as_str()),
        "the last line; the log:\n{log}"
    );
    log
}

fn has_line(log: &str, text: &str) -> bool {
    log.lines().any(|line| line == text)
}

/// Whether a line, whatever its priority, is of the event `event`.
fn has_event(log: &str, event: &str) -> bool {
    log.lines()
        .filter_map(|line| line.split_once('>'))
        .any(|(_, text)| text.split(' ').next() == Some(event))
}

/// A connection of the test itself, as root: it is refused (ADR 0005 D4). This
/// also shows that the Helper is in its loop and accepts.
fn refused_as_root(helper: &mut Proc) {
    let mut channel = Channel::new(connect_to(Path::new(SOCKET)));
    helper.wait_for_line("<4>connection_refused uid=0");
    wait_for_end(&mut channel, WAIT_LIMIT);
}

fn has_ready(socket: &UnixDatagram) -> bool {
    let mut buffer = [0u8; 4096];
    let mut ready = false;
    loop {
        match socket.recv(&mut buffer) {
            Ok(n) => {
                ready |= buffer[..n].split(|b| *b == b'\n').any(|l| l == b"READY=1");
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return ready,
            Err(e) => panic!("the notify socket: {e}"),
        }
    }
}

/// Takes datagrams until one has the line `WATCHDOG=1`, at most 10 s. Fails
/// if `READY=1` came before it.
fn ready_not_before_watchdog(socket: &UnixDatagram, helper: &mut Proc) {
    let start = Instant::now();
    let mut buffer = [0u8; 4096];
    loop {
        match socket.recv(&mut buffer) {
            Ok(n) => {
                let lines = || buffer[..n].split(|b| *b == b'\n');
                assert!(
                    !lines().any(|l| l == b"READY=1"),
                    "READY=1 before any client; the log:\n{}",
                    helper.log()
                );
                if lines().any(|l| l == b"WATCHDOG=1") {
                    return;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                helper.assert_running();
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("the notify socket: {e}"),
        }
        assert!(
            start.elapsed() < WAIT_LIMIT,
            "no WATCHDOG=1 within 10 s; the log:\n{}",
            helper.log()
        );
    }
}

/// The client's side of `whole_program_starts_and_serves`, run as UID 64999.
fn play_client() {
    let clock = Clock::new();
    let mut agent = Agent::connect(Path::new(SOCKET), &clock, saved_minimal());
    agent.run_to_steady();

    // HELLO and GET_STATUS were answered, and then the saved ruleset was
    // committed, because the Helper holds nothing.
    assert!(
        agent.agent.client().and_then(Client::held).is_some(),
        "no answer to GET_STATUS"
    );
    let want = Answer {
        phase: Phase::Restore,
        operation: Operation::SyncCommit,
        status: 0,
        reason: 0,
        detail: 0,
    };
    assert_eq!(agent.answers, [want]);
    println!("{CLIENT_MARKER}");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_starts_and_serves() {
    if std::env::var_os(CLIENT_VARIABLE).is_some() {
        play_client();
        return;
    }
    let env = Environment::new();

    let notify_path = env.temp().join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    notify.set_nonblocking(true).unwrap();
    chmod(&notify_path, 0o666);

    let mut start = Start::correct();
    start.notify_socket = Some(notify_path.to_str().unwrap().to_string());
    let mut helper = env.start(&start);
    helper.wait_for_line("<5>config_defaults file=helper.conf");

    // Read only now: the line comes after the privilege checks and the
    // clearing of the two sets (D7 steps 2 and 5). `setpriv` replaced itself,
    // so the child's PID is the Helper's.
    let proc_status = format!("/proc/{}/status", helper.child.id());
    let status = std::fs::read_to_string(&proc_status).unwrap();
    let uids: Vec<&str> = status_field(&status, "Uid").split_whitespace().collect();
    assert_eq!(uids, ["64998"; 4]);
    let gids: Vec<&str> = status_field(&status, "Gid").split_whitespace().collect();
    assert_eq!(gids, ["64998"; 4]);
    let groups: Vec<&str> = status_field(&status, "Groups").split_whitespace().collect();
    assert_eq!(groups, ["64997", "64998"]);
    assert_eq!(status_field(&status, "NoNewPrivs"), "1");
    for set in ["CapEff", "CapPrm", "CapBnd"] {
        assert_eq!(status_field(&status, set), "0000000000001000", "{set}");
    }
    for set in ["CapInh", "CapAmb"] {
        assert_eq!(status_field(&status, set), "0000000000000000", "{set}");
    }
    // Not dumpable (D7): the files in /proc/<pid> belong to root.
    assert_eq!(std::fs::metadata(&proc_status).unwrap().uid(), 0);

    refused_as_root(&mut helper);

    // Nothing is committed or settled yet, so READY=1 has not been sent; what
    // arrives later is the client's doing. The refusal is logged before the
    // first turn, so it does not show that the Helper has decided anything. In
    // every turn READY=1 is decided before WATCHDOG=1 is sent (ADR 0005,
    // "Behaviour per call"), and the first WATCHDOG=1 is due in the first turn:
    // once it is here, a READY=1 of that turn would be here too.
    ready_not_before_watchdog(&notify, &mut helper);
    assert!(!has_ready(&notify), "READY=1 before any client");
    assert!(!has_line(&helper.log(), "<5>connected"));

    let mut client = env.start_client("whole_program_starts_and_serves");
    client.wait_for("the client's marker", |line| line.contains(CLIENT_MARKER));
    let marker_at = Instant::now();
    helper.wait_for_line("<5>connected");
    while !has_ready(&notify) {
        helper.assert_running();
        assert!(
            marker_at.elapsed() < Duration::from_secs(10),
            "no READY=1 within 10 s of the client's marker; the log:\n{}",
            helper.log()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // The rules name the Network Agent's UID, the owner of the socket file,
    // and not the Helper's own (spec §25, ADR 0005 D4).
    let table = Command::new("nft")
        .args(["list", "table", "inet", "surma"])
        .output()
        .unwrap();
    assert!(table.status.success(), "no table: {table:?}");
    let rules = String::from_utf8_lossy(&table.stdout);
    assert!(rules.contains("skuid 64999"), "{rules}");
    assert!(!rules.contains("64998"), "{rules}");

    let status = client.wait_for_exit();
    assert!(status.success(), "the client: {status:?}\n{}", client.log());

    helper.wait_for_prefix("<4>connection_ended reason=");
    helper.assert_running();
    let log = helper.log();
    assert!(
        !has_event(&log, "boot_wait_limit_reached"),
        "READY=1 must come from the client, not from the limit:\n{log}"
    );
}

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_wrong_privileges_exit_10() {
    let cases: [PrivilegeCase; 7] = [
        // No group besides the service's own (U17).
        (|start| start.groups = "--groups=64998", "groups=64998"),
        (
            |start| start.bounding = BOUNDING_ONE_MORE,
            "bounding=0000000000003000",
        ),
        (|start| start.no_new_privs = false, "no_new_privs=0"),
        (|start| start.change_user = false, "uid=0"),
        // Only one group besides the GID, so that the GID alone is at fault.
        (
            |start| {
                start.gid = 0;
                start.groups = "--groups=64997";
            },
            "gid=0",
        ),
        (|start| start.groups = "--groups=0", "groups=0"),
        // The kernel sorts the list.
        (
            |start| start.groups = "--groups=64998,64997,64996",
            "groups=64996,64997,64998",
        ),
    ];
    for (fault, value) in cases {
        let env = Environment::new();
        let mut start = Start::correct();
        fault(&mut start);
        let log = failed_start(&env, &start, "Environment", 10);
        let reported = log.lines().any(|line| {
            line.starts_with("<3>privileges_unexpected ")
                && line.split(' ').any(|part| part == value)
        });
        assert!(
            reported,
            "no privileges_unexpected with {value}; the log:\n{log}"
        );
    }
}

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_pid_namespace_exit_10() {
    let env = Environment::new();
    let mut start = Start::correct();
    start.new_pid_namespace = true;
    // `/dev/null` is deliberate: ending `unshare` does not end its child, and
    // a Helper without this check then ends with 13 by itself instead of
    // outliving the test.
    start.null_input = true;
    let log = failed_start(&env, &start, "Environment", 10);
    assert!(
        has_line(&log, "<3>pid_namespace_unexpected"),
        "the log:\n{log}"
    );
    assert!(!has_event(&log, "privileges_unexpected"), "the log:\n{log}");
    assert!(!has_event(&log, "listener_unusable"), "the log:\n{log}");
}

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_helper_conf() {
    {
        let env = Environment::new();
        install(
            &config_path("helper.conf"),
            SHORT_WAIT_CONF.as_bytes(),
            HELPER_GID,
        );
        let before_start = Instant::now();
        let mut helper = env.start(&Start::correct());
        refused_as_root(&mut helper);
        helper.assert_running();
        let log = helper.log();
        assert!(!has_event(&log, "config_defaults"), "the log:\n{log}");

        // With no client nothing is restored, so the limit of the file is
        // what ends the wait (ADR 0005 D6).
        let line = "<3>boot_wait_limit_reached protected=0";
        helper.wait_for_within(Duration::from_secs(20), line, |l| l == line);
        let waited = before_start.elapsed();
        assert!(
            waited >= Duration::from_secs(10),
            "{line} after {waited:?}, before the limit of 10 s"
        );
        helper.assert_running();
    }

    let env = Environment::new();
    install(
        &config_path("helper.conf"),
        b"[timers]\nno_such_key = 1\n",
        HELPER_GID,
    );
    let log = failed_start(&env, &Start::correct(), "Configuration", 11);
    assert!(
        has_line(
            &log,
            "<3>input_error file=helper.conf kind=unknown_key line=2 errno=0"
        ),
        "the log:\n{log}"
    );
    assert!(!has_event(&log, "config_defaults"), "the log:\n{log}");
}

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_socket_checks_exit_13() {
    type Fault = fn(&mut Start);
    let cases: [(Fault, &str); 6] = [
        (
            |start| start.null_input = true,
            "<3>listener_unusable kind=NotSocket",
        ),
        (
            |_| chmod(Path::new(SOCKET), 0o660),
            "<3>socket_file_refused kind=Mode",
        ),
        (
            |_| give_to(Path::new(SOCKET), 0),
            "<3>socket_file_refused kind=Owner",
        ),
        (
            |_| give_to(Path::new(SOCKET), HELPER_UID),
            "<3>socket_file_refused kind=Owner",
        ),
        (
            |_| chmod(Path::new(RUN_DIR), 0o775),
            "<3>socket_file_refused kind=Mode",
        ),
        (
            |_| give_to(Path::new(RUN_DIR), AGENT_UID),
            "<3>socket_file_refused kind=Owner",
        ),
    ];
    for (number, (fault, line)) in cases.into_iter().enumerate() {
        let env = Environment::new();
        let mut start = Start::correct();
        fault(&mut start);
        let log = failed_start(&env, &start, "IpcSetup", 13);
        assert!(
            has_line(&log, line),
            "case {number}: no {line}; the log:\n{log}"
        );
    }
}

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_start_order() {
    fn relative_notify(start: &mut Start) {
        start.notify_socket = Some("run/x".to_string());
    }
    fn absent_notify(env: &Environment, start: &mut Start) {
        let path = env.temp().join("absent.sock");
        start.notify_socket = Some(path.to_str().unwrap().to_string());
    }

    // The wrong bounding set before the invalid NOTIFY_SOCKET (D7 steps 2, 3).
    {
        let env = Environment::new();
        let mut start = Start::correct();
        start.bounding = BOUNDING_ONE_MORE;
        relative_notify(&mut start);
        let log = failed_start(&env, &start, "Environment", 10);
        assert!(has_event(&log, "privileges_unexpected"), "the log:\n{log}");
        assert!(!has_event(&log, "notify_socket_invalid"), "the log:\n{log}");
    }
    // NOTIFY_SOCKET before the socket checks (steps 3, 4).
    {
        let env = Environment::new();
        let mut start = Start::correct();
        relative_notify(&mut start);
        start.null_input = true;
        let log = failed_start(&env, &start, "Environment", 10);
        assert!(has_event(&log, "notify_socket_invalid"), "the log:\n{log}");
        assert!(!has_event(&log, "listener_unusable"), "the log:\n{log}");
    }
    // The listener before the socket file (D4).
    {
        let env = Environment::new();
        let mut start = Start::correct();
        start.null_input = true;
        chmod(Path::new(SOCKET), 0o660);
        let log = failed_start(&env, &start, "IpcSetup", 13);
        assert!(has_event(&log, "listener_unusable"), "the log:\n{log}");
        assert!(!has_event(&log, "socket_file_refused"), "the log:\n{log}");
    }
    // The socket checks before the inputs (D7 steps 4, 5).
    {
        let env = Environment::new();
        chmod(Path::new(SOCKET), 0o660);
        std::fs::remove_file(config_path("surma.conf")).unwrap();
        let log = failed_start(&env, &Start::correct(), "IpcSetup", 13);
        assert!(has_event(&log, "socket_file_refused"), "the log:\n{log}");
        assert!(!has_event(&log, "input_error"), "the log:\n{log}");
    }
    // The inputs before the notify socket's connect (D7 steps 5, 6).
    {
        let env = Environment::new();
        std::fs::remove_file(config_path("surma.conf")).unwrap();
        let mut start = Start::correct();
        absent_notify(&env, &mut start);
        let log = failed_start(&env, &start, "Configuration", 11);
        let reported = log
            .lines()
            .any(|l| l.starts_with("<3>input_error file=surma.conf kind=missing "));
        assert!(reported, "the log:\n{log}");
        assert!(!has_event(&log, "notify_connect_failed"), "the log:\n{log}");
    }
    // The absent notify socket alone, which the row above relies on.
    {
        let env = Environment::new();
        let mut start = Start::correct();
        absent_notify(&env, &mut start);
        let log = failed_start(&env, &start, "Environment", 10);
        let reported = log
            .lines()
            .filter_map(|line| line.split_once('>'))
            .any(|(_, text)| text == "notify_connect_failed errno=2");
        assert!(reported, "the log:\n{log}");
    }
}

/// What is made wrong about one path.
enum Change {
    /// Another owner, UID 64998.
    Owner,
    Group(u32),
    Mode(u32),
}

/// One wrong path, and what the two log lines must say about it (ADR 0005 D7,
/// "Log lines").
struct PermissionCase {
    path: &'static str,
    label: &'static str,
    change: Change,
    /// The owner, group and mode of the `wrong_permissions` line.
    found: &'static str,
    /// Its expected owner, group and mode.
    expected: &'static str,
}

const SHARED_DIR: &str = "expected_owner=0 expected_group=64997 expected_mode=0750";
const SHARED_FILE: &str = "expected_owner=0 expected_group=64997 expected_mode=0640";
const OWN_DIR: &str = "expected_owner=0 expected_group=64998 expected_mode=0750";
const OWN_FILE: &str = "expected_owner=0 expected_group=64998 expected_mode=0640";

/// The start fails with 11. There is one `input_error` line, and directly
/// before it the complete `wrong_permissions` line.
fn refused_permissions(case: &PermissionCase) {
    let env = Environment::new();
    let path = Path::new(case.path);
    // The two optional files and a second key are not in the environment's
    // layout.
    if case.path.ends_with("7.pub") {
        let key = format!("{}\n", hex_of(&vector_key(1)));
        install(path, key.as_bytes(), HELPER_GID);
    }
    if case.path.ends_with("helper.conf") {
        install(path, HELPER_CONF.as_bytes(), HELPER_GID);
    }
    if case.path.ends_with("failsafe.conf") {
        install(path, FAILSAFE_CONF.as_bytes(), HELPER_GID);
    }
    let kind = match case.change {
        Change::Owner => {
            set_owner(path, HELPER_UID);
            "owner"
        }
        Change::Group(gid) => {
            set_group(path, gid);
            "group"
        }
        Change::Mode(mode) => {
            chmod(path, mode);
            "mode"
        }
    };
    let log = failed_start(&env, &Start::correct(), "Configuration", 11);

    let lines: Vec<&str> = log.lines().collect();
    let errors: Vec<usize> = (0..lines.len())
        .filter(|i| lines[*i].starts_with("<3>input_error "))
        .collect();
    assert_eq!(
        errors.len(),
        1,
        "{}: one input_error line; the log:\n{log}",
        case.path
    );
    let at = errors[0];
    let want = format!(
        "<3>input_error file={} kind={kind} line=0 errno=0",
        case.label
    );
    assert_eq!(lines[at], want, "{}; the log:\n{log}", case.path);

    let want = format!(
        "<3>wrong_permissions path={} {} {}",
        case.path, case.found, case.expected
    );
    assert!(at > 0, "{}: no line before; the log:\n{log}", case.path);
    assert_eq!(lines[at - 1], want, "{}; the log:\n{log}", case.path);
}

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_input_owner_exit_11() {
    let cases = [
        // A wrong owner.
        PermissionCase {
            path: "/etc/surma",
            label: "config_dir",
            change: Change::Owner,
            found: "owner=64998 group=64997 mode=0750",
            expected: SHARED_DIR,
        },
        PermissionCase {
            path: "/etc/surma/surma.conf",
            label: "surma.conf",
            change: Change::Owner,
            found: "owner=64998 group=64997 mode=0640",
            expected: SHARED_FILE,
        },
        PermissionCase {
            path: "/etc/surma/helper.conf",
            label: "helper.conf",
            change: Change::Owner,
            found: "owner=64998 group=64998 mode=0640",
            expected: OWN_FILE,
        },
        PermissionCase {
            path: "/etc/surma/failsafe.conf",
            label: "failsafe.conf",
            change: Change::Owner,
            found: "owner=64998 group=64998 mode=0640",
            expected: OWN_FILE,
        },
        PermissionCase {
            path: "/etc/surma/ruleset-keys",
            label: "ruleset-keys",
            change: Change::Owner,
            found: "owner=64998 group=64998 mode=0750",
            expected: OWN_DIR,
        },
        PermissionCase {
            path: "/etc/surma/ruleset-keys/1.pub",
            label: "ruleset-keys/entry",
            change: Change::Owner,
            found: "owner=64998 group=64998 mode=0640",
            expected: OWN_FILE,
        },
        PermissionCase {
            path: "/etc/surma/identity",
            label: "identity",
            change: Change::Owner,
            found: "owner=64998 group=64997 mode=0750",
            expected: SHARED_DIR,
        },
        PermissionCase {
            path: "/etc/surma/identity/host-id",
            label: "host-id",
            change: Change::Owner,
            found: "owner=64998 group=64997 mode=0640",
            expected: SHARED_FILE,
        },
        // A wrong group.
        PermissionCase {
            path: "/etc/surma/surma.conf",
            label: "surma.conf",
            change: Change::Group(0),
            found: "owner=0 group=0 mode=0640",
            expected: SHARED_FILE,
        },
        PermissionCase {
            path: "/etc/surma/helper.conf",
            label: "helper.conf",
            change: Change::Group(SHARED_GID),
            found: "owner=0 group=64997 mode=0640",
            expected: OWN_FILE,
        },
        PermissionCase {
            path: "/etc/surma/ruleset-keys",
            label: "ruleset-keys",
            change: Change::Group(SHARED_GID),
            found: "owner=0 group=64997 mode=0750",
            expected: OWN_DIR,
        },
        PermissionCase {
            path: "/etc/surma/identity",
            label: "identity",
            change: Change::Group(HELPER_GID),
            found: "owner=0 group=64998 mode=0750",
            expected: SHARED_DIR,
        },
        PermissionCase {
            path: "/etc/surma",
            label: "config_dir",
            change: Change::Group(0),
            found: "owner=0 group=0 mode=0750",
            expected: SHARED_DIR,
        },
        PermissionCase {
            path: "/etc/surma/failsafe.conf",
            label: "failsafe.conf",
            change: Change::Group(SHARED_GID),
            found: "owner=0 group=64997 mode=0640",
            expected: OWN_FILE,
        },
        PermissionCase {
            path: "/etc/surma/ruleset-keys/1.pub",
            label: "ruleset-keys/entry",
            change: Change::Group(SHARED_GID),
            found: "owner=0 group=64997 mode=0640",
            expected: OWN_FILE,
        },
        PermissionCase {
            path: "/etc/surma/identity/host-id",
            label: "host-id",
            change: Change::Group(HELPER_GID),
            found: "owner=0 group=64998 mode=0640",
            expected: SHARED_FILE,
        },
        // A wrong mode.
        PermissionCase {
            path: "/etc/surma",
            label: "config_dir",
            change: Change::Mode(0o755),
            found: "owner=0 group=64997 mode=0755",
            expected: SHARED_DIR,
        },
        PermissionCase {
            path: "/etc/surma/surma.conf",
            label: "surma.conf",
            change: Change::Mode(0o644),
            found: "owner=0 group=64997 mode=0644",
            expected: SHARED_FILE,
        },
        PermissionCase {
            path: "/etc/surma/ruleset-keys/1.pub",
            label: "ruleset-keys/entry",
            change: Change::Mode(0o644),
            found: "owner=0 group=64998 mode=0644",
            expected: OWN_FILE,
        },
        PermissionCase {
            path: "/etc/surma/helper.conf",
            label: "helper.conf",
            change: Change::Mode(0o600),
            found: "owner=0 group=64998 mode=0600",
            expected: OWN_FILE,
        },
        PermissionCase {
            path: "/etc/surma/identity",
            label: "identity",
            change: Change::Mode(0o2750),
            found: "owner=0 group=64997 mode=2750",
            expected: SHARED_DIR,
        },
        PermissionCase {
            path: "/etc/surma/failsafe.conf",
            label: "failsafe.conf",
            change: Change::Mode(0o644),
            found: "owner=0 group=64998 mode=0644",
            expected: OWN_FILE,
        },
        PermissionCase {
            path: "/etc/surma/ruleset-keys",
            label: "ruleset-keys",
            change: Change::Mode(0o755),
            found: "owner=0 group=64998 mode=0755",
            expected: OWN_DIR,
        },
        PermissionCase {
            path: "/etc/surma/identity/host-id",
            label: "host-id",
            change: Change::Mode(0o644),
            found: "owner=0 group=64997 mode=0644",
            expected: SHARED_FILE,
        },
        // The line names the key that is wrong.
        PermissionCase {
            path: "/etc/surma/ruleset-keys/7.pub",
            label: "ruleset-keys/entry",
            change: Change::Mode(0o644),
            found: "owner=0 group=64998 mode=0644",
            expected: OWN_FILE,
        },
    ];
    for case in &cases {
        refused_permissions(case);
    }

    // A malformed host ID with the right owner, group and mode does not stop
    // the Helper (ADR 0005 D8).
    let env = Environment::new();
    install(
        &config_path("identity/host-id"),
        b"not-a-uuid\n",
        SHARED_GID,
    );
    let mut helper = env.start(&Start::correct());
    helper.wait_for_line("<3>host_id_unusable file=host-id kind=malformed errno=0");
    refused_as_root(&mut helper);
    helper.assert_running();
    let log = helper.log();
    assert!(!has_event(&log, "wrong_permissions"), "the log:\n{log}");
    assert!(!has_event(&log, "input_error"), "the log:\n{log}");
}
