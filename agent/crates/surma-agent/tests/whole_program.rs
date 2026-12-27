//! The built program `surma-agent`, alone and with `surma-helper`, each with its
//! own user and privileges (ADR 0005 D2, D4, D6, D7, U11 and "Test plan", whole
//! programs, step 4a of issue #29; ADR 0004 D9, D10; spec §17, §25).
//!
//! Every test runs as root in a private network namespace and starts the
//! programs with `setpriv`: the Network Agent as UID and GID 64999, with one
//! further group and no capability; the Helper as 64998, with one further group
//! and exactly `CAP_NET_ADMIN`. The tests share `/etc/surma`, `/run/surma` and
//! `/var/lib/surma`, so they run one at a time (`--test-threads=1`).
//!
//! The one further group of both is 64997, which stands for `surma`. What is in
//! `/etc/surma` belongs to root and has the groups and modes of ADR 0005 D2;
//! a wrong one is judged by D7 and U17 (spec §9, "Owner, group and mode").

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
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use common::{
    HelperSide, OP_HELLO, OP_STARTUP_COMPLETE, OP_SYNC_COMMIT, TempDir, accept, chmod, file_of,
    hex_of, listening_socket, try_accept, vector_key, write_file,
};
use surma_agent::Channel;

const AGENT_UID: u32 = 64_999;
const HELPER_UID: u32 = 64_998;
/// The GID that stands for the group `surma`.
const SHARED_GID: u32 = 64_997;

const CONFIG_DIR: &str = "/etc/surma";
const RUN_DIR: &str = "/run/surma";
const STATE_DIR: &str = "/var/lib/surma";
const SOCKET: &str = "/run/surma/helper.sock";

const SURMA_CONF: &str = "[controller]\naddresses = 10.46.10.5, 2001:db8:46:10::5\n\
                          stream_port = 9443\nenrollment_port = 9444\n";
const AGENT_CONF: &str = "[controller]\nendpoint = surma.example.com\n";
const HOST_ID_TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff\n";

/// Read only by this file: set for the process that sends the control datagram.
const CONTROL_VARIABLE: &str = "SURMA_AGENT_WHOLE_PROGRAM_CONTROL";
const CONTROL_MARKER: &str = "surma-whole-program-control-sent";

const PATH_VARIABLE: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const WAIT_LIMIT: Duration = Duration::from_secs(10);

/// The first answer of a restore and of a reload (ADR 0004 D10).
const RESTORED: &str = "<6>answer phase=restore operation=SYNC_COMMIT status=0 reason=0 detail=0";
const RELOADED: &str = "<6>answer phase=reload operation=SYNC_COMMIT status=0 reason=0 detail=0";

static LOCK: Mutex<()> = Mutex::new(());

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

    /// Waits at most `limit` for a complete line that `matches`, and fails at
    /// once with the whole log if the process has ended without it.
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
        self.wait_for_within(WAIT_LIMIT, text, |line| line == text)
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

/// How one Network Agent is started. `correct` is what its unit gives it.
struct Start {
    /// Without it `--reuid` is left out, and the program runs as UID 0.
    change_uid: bool,
    gid: u32,
    groups: &'static str,
    /// Through `unshare`, so that the program's parent is outside its PID
    /// namespace.
    new_pid_namespace: bool,
    no_new_privs: bool,
    bounding: &'static str,
    inheritable: &'static str,
    ambient: &'static str,
    notify_socket: Option<String>,
}

impl Start {
    fn correct() -> Start {
        Start {
            change_uid: true,
            gid: AGENT_UID,
            groups: "--groups=64999,64997",
            new_pid_namespace: false,
            no_new_privs: true,
            bounding: "--bounding-set=-all",
            inheritable: "--inh-caps=-all",
            ambient: "--ambient-caps=-all",
            notify_socket: None,
        }
    }
}

/// A fault in how the Network Agent is started, and the value that the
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

fn require_private_netns() {
    let dev = std::fs::read_to_string("/proc/self/net/dev").unwrap();
    let interfaces: Vec<&str> = dev
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim())
        .collect();
    assert_eq!(
        interfaces,
        ["lo"],
        "refusing to run: these tests flush the nftables ruleset and need a private network \
         namespace whose only interface is lo"
    );
}

fn flush_ruleset() {
    let out = Command::new("nft")
        .args(["flush", "ruleset"])
        .output()
        .expect("nft must be installed");
    assert!(out.status.success(), "nft flush ruleset failed: {out:?}");
}

/// A directory of mode 0750 whatever the umask, of the group `gid`.
fn new_dir(path: &Path, gid: u32) {
    std::fs::create_dir(path).unwrap_or_else(|e| panic!("cannot create {path:?}: {e}"));
    set_group(path, gid);
    chmod(path, 0o750);
}

/// A file of mode 0640 in `/etc/surma`, of the group `gid`.
fn new_config_file(name: &str, bytes: &[u8], gid: u32) {
    let path = config_path(name);
    write_file(&path, bytes, 0o640);
    set_group(&path, gid);
}

fn set_group(path: &Path, gid: u32) {
    chown(path, None, Some(gid)).unwrap_or_else(|e| panic!("cannot chgrp {path:?}: {e}"));
}

fn config_path(name: &str) -> PathBuf {
    Path::new(CONFIG_DIR).join(name)
}

fn give_to(path: &Path, uid: u32) {
    chown(path, Some(uid), Some(uid)).unwrap_or_else(|e| panic!("cannot chown {path:?}: {e}"));
}

/// Puts the vector's file in place of `ruleset.bin`: a new file of the Network
/// Agent's, then a rename.
fn save_ruleset(vector: &str) {
    let new = Path::new(STATE_DIR).join("ruleset.new");
    write_file(&new, &file_of(vector), 0o600);
    give_to(&new, AGENT_UID);
    std::fs::rename(&new, Path::new(STATE_DIR).join("ruleset.bin")).unwrap();
}

impl Environment {
    fn new() -> Environment {
        require_root();
        require_private_netns();
        let guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        for dir in [CONFIG_DIR, RUN_DIR, STATE_DIR] {
            assert!(
                std::fs::symlink_metadata(dir).is_err(),
                "{dir} exists: these tests create and remove it, and touch nothing that is there"
            );
        }
        flush_ruleset();
        let mut env = Environment {
            made: Vec::new(),
            temp: None,
            listener: None,
            starts: Cell::new(0),
            _guard: guard,
        };
        for dir in [CONFIG_DIR, RUN_DIR, STATE_DIR] {
            std::fs::create_dir(dir).unwrap_or_else(|e| panic!("cannot create {dir}: {e}"));
            env.made.push(PathBuf::from(dir));
            chmod(Path::new(dir), 0o755);
        }

        set_group(Path::new(CONFIG_DIR), SHARED_GID);
        chmod(Path::new(CONFIG_DIR), 0o750);
        new_dir(&config_path("ruleset-keys"), HELPER_UID);
        new_dir(&config_path("identity"), SHARED_GID);
        new_config_file("surma.conf", SURMA_CONF.as_bytes(), SHARED_GID);
        new_config_file("agent.conf", AGENT_CONF.as_bytes(), AGENT_UID);
        let key = format!("{}\n", hex_of(&vector_key(1)));
        new_config_file("ruleset-keys/1.pub", key.as_bytes(), HELPER_UID);
        new_config_file("identity/host-id", HOST_ID_TEXT.as_bytes(), SHARED_GID);

        chmod(Path::new(STATE_DIR), 0o700);
        give_to(Path::new(STATE_DIR), AGENT_UID);
        save_ruleset("minimal");

        let temp = TempDir::new("whole");
        chmod(temp.path(), 0o755);
        let program = temp.path().join("surma-agent");
        std::fs::copy(env!("CARGO_BIN_EXE_surma-agent"), &program).unwrap();
        chmod(&program, 0o755);
        let control = temp.path().join("control");
        std::fs::copy(std::env::current_exe().unwrap(), &control).unwrap();
        chmod(&control, 0o755);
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

    fn listener(&self) -> &OwnedFd {
        self.listener.as_ref().unwrap()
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

    /// `setpriv`, through `unshare` if asked, with the options of `start` and
    /// no program yet.
    fn privileged(&self, start: &Start) -> Command {
        let mut command = if start.new_pid_namespace {
            let mut command = Command::new("unshare");
            command.args(["--pid", "--fork", "--", "setpriv"]);
            command
        } else {
            Command::new("setpriv")
        };
        command
            .env_clear()
            .env("PATH", PATH_VARIABLE)
            .stdin(Stdio::null());
        if let Some(path) = &start.notify_socket {
            command.env("NOTIFY_SOCKET", path);
        }
        if start.change_uid {
            command.arg(format!("--reuid={AGENT_UID}"));
        }
        command.arg(format!("--regid={}", start.gid));
        command.arg(start.groups);
        if start.no_new_privs {
            command.arg("--no-new-privs");
        }
        command
            .arg(start.bounding)
            .arg(start.inheritable)
            .arg(start.ambient)
            .arg("--");
        command
    }

    fn start_agent(&self, start: &Start) -> Proc {
        let mut command = self.privileged(start);
        command.arg(self.temp().join("surma-agent"));
        self.spawn(command, "agent", false)
    }

    /// This test executable again, with the Network Agent's user and
    /// privileges, to send one datagram to `notify_socket`.
    fn start_control(&self, test: &str, notify_socket: &str) -> Proc {
        let mut start = Start::correct();
        start.notify_socket = Some(notify_socket.to_string());
        let mut command = self.privileged(&start);
        command
            .env(CONTROL_VARIABLE, "1")
            .arg(self.temp().join("control"))
            .args(["--exact", test, "--ignored", "--nocapture"]);
        self.spawn(command, "control", true)
    }

    /// The Helper, from the copy in the temporary directory, with the listening
    /// socket as its standard input. The options are those of
    /// `surma-helper/tests/whole_program.rs`.
    fn start_helper(&self) -> Proc {
        let mut command = Command::new("setpriv");
        command
            .env_clear()
            .env("PATH", PATH_VARIABLE)
            .arg(format!("--reuid={HELPER_UID}"))
            .arg(format!("--regid={HELPER_UID}"))
            .args([
                "--groups=64998,64997",
                "--no-new-privs",
                "--bounding-set=-all,+net_admin",
                "--inh-caps=-all,+net_admin",
                "--ambient-caps=-all,+net_admin",
                "--",
            ])
            .arg(self.temp().join("surma-helper"))
            .stdin(Stdio::from(self.listener().try_clone().unwrap()));
        self.spawn(command, "helper", false)
    }
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

/// A start that must fail with `code`; the last line is the exit line (ADR
/// 0004 D9, D10). Returns the whole log.
fn failed_start(env: &Environment, start: &Start, name: &str, code: i32) -> String {
    let mut agent = env.start_agent(start);
    let status = agent.wait_for_exit();
    let log = agent.log();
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

fn count_line(log: &str, text: &str) -> usize {
    log.lines().filter(|line| *line == text).count()
}

/// Whether a line, whatever its priority, is of the event `event`.
fn has_event(log: &str, event: &str) -> bool {
    log.lines()
        .filter_map(|line| line.split_once('>'))
        .any(|(_, text)| text.split(' ').next() == Some(event))
}

/// The `Helper`'s side takes the connection and commits the saved ruleset
/// `minimal`, generation 42.
fn commits_minimal(env: &Environment) -> HelperSide {
    let mut side = HelperSide::new();
    side.connect(accept(env.listener(), WAIT_LIMIT));
    side.run_until(WAIT_LIMIT, "SYNC_COMMIT", |s| s.count(OP_SYNC_COMMIT) >= 1);
    assert_eq!(side.generation(), 42);
    side
}

fn table_listing() -> String {
    let table = Command::new("nft")
        .args(["list", "table", "inet", "surma"])
        .output()
        .unwrap();
    assert!(table.status.success(), "no table: {table:?}");
    String::from_utf8_lossy(&table.stdout).into_owned()
}

/// Ends the connection `held` and takes the next one. The Network Agent reads
/// the saved ruleset, and writes its line about it, before every connect (D7),
/// so what the file was when `held` was dropped has been read and logged when
/// this returns. That holds only if `held` was still open then: the caller
/// changes the file and calls this within `HEARTBEAT_TIMEOUT` (5 s) of taking
/// `held`, after which the Network Agent ends an unanswered connection itself.
fn read_again(env: &Environment, held: Channel) -> Channel {
    drop(held);
    accept(env.listener(), WAIT_LIMIT)
}

/// The lines about the saved ruleset, in order.
fn saved_ruleset_lines(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|line| {
            has_event(line, "saved_ruleset_unusable") || has_event(line, "saved_ruleset_missing")
        })
        .collect()
}

/// D7, "A saved ruleset that cannot be used": the line is written again only if
/// the file, the kind or the errno differs from that of the read before. The
/// owner, group and mode that were found do not count. `held` is a connection
/// of `agent` just taken, and `ruleset.bin` is usable.
fn logs_a_saved_ruleset_fault_once(env: &Environment, agent: &mut Proc, held: Channel) {
    const MODE: &str = "<4>saved_ruleset_unusable file=ruleset.bin kind=mode errno=0";
    const OWNER: &str = "<4>saved_ruleset_unusable file=ruleset.bin kind=owner errno=0";
    let ruleset = Path::new(STATE_DIR).join("ruleset.bin");
    let log = agent.log();
    assert!(saved_ruleset_lines(&log).is_empty(), "the log:\n{log}");

    chmod(&ruleset, 0o666);
    let held = read_again(env, held);
    let log = agent.log();
    assert_eq!(saved_ruleset_lines(&log), [MODE], "the log:\n{log}");

    // Another mode, the same outcome: it has been read, and no line came.
    chmod(&ruleset, 0o622);
    let held = read_again(env, held);
    let log = agent.log();
    assert_eq!(saved_ruleset_lines(&log), [MODE], "the log:\n{log}");

    // The owner is judged before the mode.
    give_to(&ruleset, 0);
    let held = read_again(env, held);
    let log = agent.log();
    assert_eq!(saved_ruleset_lines(&log), [MODE, OWNER], "the log:\n{log}");

    // Another mode under the wrong owner.
    chmod(&ruleset, 0o600);
    let _held = read_again(env, held);
    let log = agent.log();
    assert_eq!(saved_ruleset_lines(&log), [MODE, OWNER], "the log:\n{log}");
    agent.assert_running();
}

/// The control process's side of `whole_program_agent_starts_and_serves`.
fn send_control() {
    let path = std::env::var_os("NOTIFY_SOCKET").expect("NOTIFY_SOCKET");
    let socket = UnixDatagram::unbound().unwrap();
    socket.send_to(b"control", path).unwrap();
    println!("{CONTROL_MARKER}");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_agent_starts_and_serves() {
    if std::env::var_os(CONTROL_VARIABLE).is_some() {
        send_control();
        return;
    }
    let env = Environment::new();

    let notify_path = env.temp().join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    notify.set_nonblocking(true).unwrap();
    chmod(&notify_path, 0o666);
    let notify_name = notify_path.to_str().unwrap().to_string();
    let mut buffer = [0u8; 4096];

    // First a process like the Network Agent shows that a datagram from it
    // would arrive.
    let mut control = env.start_control("whole_program_agent_starts_and_serves", &notify_name);
    let status = control.wait_for_exit();
    assert!(
        status.success(),
        "the control: {status:?}\n{}",
        control.log()
    );
    assert!(
        control.log().contains(CONTROL_MARKER),
        "the control sent nothing:\n{}",
        control.log()
    );
    let n = notify.recv(&mut buffer).expect("the control datagram");
    assert_eq!(&buffer[..n], b"control");

    let mut start = Start::correct();
    start.notify_socket = Some(notify_name);
    let mut agent = env.start_agent(&start);
    agent.wait_for_line("<5>connected");

    // `setpriv` replaced itself, so the child's PID is the Network Agent's.
    let proc_status = format!("/proc/{}/status", agent.child.id());
    let status = std::fs::read_to_string(&proc_status).unwrap();
    let uids: Vec<&str> = status_field(&status, "Uid").split_whitespace().collect();
    assert_eq!(uids, ["64999"; 4]);
    let gids: Vec<&str> = status_field(&status, "Gid").split_whitespace().collect();
    assert_eq!(gids, ["64999"; 4]);
    let groups: Vec<&str> = status_field(&status, "Groups").split_whitespace().collect();
    assert_eq!(groups, ["64997", "64999"]);
    assert_eq!(status_field(&status, "NoNewPrivs"), "1");
    for set in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        assert_eq!(status_field(&status, set), "0000000000000000", "{set}");
    }
    // Not dumpable (D7): the files in /proc/<pid> belong to root.
    assert_eq!(std::fs::metadata(&proc_status).unwrap().uid(), 0);

    let mut side = commits_minimal(&env);
    assert!(side.is_connected());
    side.run_for(Duration::from_secs(11));
    assert!(side.is_connected());

    let hellos = side.count(OP_HELLO);
    side.close();
    side.connect(accept(env.listener(), WAIT_LIMIT));
    side.run_until(WAIT_LIMIT, "the second HELLO", |s| {
        s.count(OP_HELLO) > hellos
    });
    agent.assert_running();

    match notify.recv(&mut buffer) {
        Ok(n) => panic!("the Network Agent sent {:?}", &buffer[..n]),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock, "{e}"),
    }
    let log = agent.log();
    assert!(!has_event(&log, "input_error"), "the log:\n{log}");
    assert!(!has_event(&log, "no_controller_contact"), "the log:\n{log}");
    assert!(!has_event(&log, "wrong_permissions"), "the log:\n{log}");

    // A new connection, so that the one held over the next step is fresh.
    side.close();
    let held = accept(env.listener(), WAIT_LIMIT);
    logs_a_saved_ruleset_fault_once(&env, &mut agent, held);
}

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_agent_wrong_privileges_exit_10() {
    let cases: [PrivilegeCase; 8] = [
        (
            |start| start.bounding = "--bounding-set=-all,+net_admin",
            "bounding=0000000000001000",
        ),
        // The three sets as the Helper has them.
        (
            |start| {
                start.bounding = "--bounding-set=-all,+net_admin";
                start.inheritable = "--inh-caps=-all,+net_admin";
                start.ambient = "--ambient-caps=-all,+net_admin";
            },
            "effective=0000000000001000",
        ),
        (|start| start.no_new_privs = false, "no_new_privs=0"),
        (|start| start.change_uid = false, "uid=0"),
        // Only one group besides the GID, so that the GID alone is at fault.
        (
            |start| {
                start.gid = 0;
                start.groups = "--groups=64997";
            },
            "gid=0",
        ),
        // The kernel sorts the list.
        (|start| start.groups = "--groups=64999,0", "groups=0,64999"),
        (
            |start| start.groups = "--groups=64999,64997,64996",
            "groups=64996,64997,64999",
        ),
        // No group besides the GID (U17).
        (|start| start.groups = "--groups=64999", "groups=64999"),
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
fn whole_program_agent_pid_namespace_exit_10() {
    let env = Environment::new();
    // Deliberate: ending `unshare` does not end its child, and a Network Agent
    // without this check then ends with 11 by itself instead of outliving the
    // test.
    std::fs::remove_file(config_path("surma.conf")).unwrap();
    let mut start = Start::correct();
    start.new_pid_namespace = true;
    let log = failed_start(&env, &start, "Environment", 10);
    assert!(
        has_line(&log, "<3>pid_namespace_unexpected"),
        "the log:\n{log}"
    );
    assert!(!has_event(&log, "privileges_unexpected"), "the log:\n{log}");
    assert!(!has_event(&log, "input_error"), "the log:\n{log}");
}

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_agent_conf() {
    // The fault, its `input_error` line, and the `wrong_permissions` line that
    // comes directly before it, if the fault is one of owner, group or mode.
    type Case = (fn(), &'static str, Option<&'static str>);
    let cases: [Case; 5] = [
        (
            || std::fs::remove_file(config_path("agent.conf")).unwrap(),
            "<3>input_error file=agent.conf kind=missing line=0 errno=0",
            None,
        ),
        (
            || {
                write_file(
                    &config_path("agent.conf"),
                    b"[controller]\nendpoint = surma.example.com\nno_such_key = 1\n",
                    0o640,
                );
            },
            "<3>input_error file=agent.conf kind=unknown_key line=3 errno=0",
            None,
        ),
        (
            || give_to(&config_path("agent.conf"), AGENT_UID),
            "<3>input_error file=agent.conf kind=owner line=0 errno=0",
            Some(
                "<3>wrong_permissions path=/etc/surma/agent.conf owner=64999 group=64999 \
                 mode=0640 expected_owner=0 expected_group=64999 expected_mode=0640",
            ),
        ),
        (
            || set_group(&config_path("agent.conf"), SHARED_GID),
            "<3>input_error file=agent.conf kind=group line=0 errno=0",
            Some(
                "<3>wrong_permissions path=/etc/surma/agent.conf owner=0 group=64997 \
                 mode=0640 expected_owner=0 expected_group=64999 expected_mode=0640",
            ),
        ),
        (
            || chmod(&config_path("agent.conf"), 0o644),
            "<3>input_error file=agent.conf kind=mode line=0 errno=0",
            Some(
                "<3>wrong_permissions path=/etc/surma/agent.conf owner=0 group=64999 \
                 mode=0644 expected_owner=0 expected_group=64999 expected_mode=0640",
            ),
        ),
    ];
    for (fault, line, wrong) in cases {
        let env = Environment::new();
        fault();
        let mut agent = env.start_agent(&Start::correct());
        agent.wait_for_line("<3>no_controller_contact");

        let mut side = commits_minimal(&env);
        assert!(side.is_connected());
        side.run_for(Duration::from_secs(3));
        assert!(side.is_connected());
        agent.assert_running();

        let log = agent.log();
        let lines: Vec<&str> = log.lines().collect();
        let at = lines
            .iter()
            .position(|l| *l == line)
            .unwrap_or_else(|| panic!("no {line}; the log:\n{log}"));
        assert_eq!(
            lines.get(at + 1),
            Some(&"<3>no_controller_contact"),
            "the line after {line}; the log:\n{log}"
        );
        assert_eq!(
            count_line(&log, "<3>no_controller_contact"),
            1,
            "the log:\n{log}"
        );
        assert_eq!(count_line(&log, line), 1, "the log:\n{log}");
        match wrong {
            Some(wrong) => {
                let before = at.checked_sub(1).and_then(|i| lines.get(i));
                assert_eq!(
                    before,
                    Some(&wrong),
                    "the line before {line}; the log:\n{log}"
                );
                assert_eq!(count_line(&log, wrong), 1, "the log:\n{log}");
            }
            None => assert!(!has_event(&log, "wrong_permissions"), "the log:\n{log}"),
        }
    }
}

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_agent_inputs_exit_11() {
    // The fault, how the one `input_error` line begins, and the
    // `wrong_permissions` line that comes directly before it, if any.
    type Case = (fn(), &'static str, Option<&'static str>);
    let cases: [Case; 5] = [
        (
            || std::fs::remove_file(config_path("surma.conf")).unwrap(),
            "<3>input_error file=surma.conf kind=missing ",
            None,
        ),
        (
            || give_to(&config_path("surma.conf"), AGENT_UID),
            "<3>input_error file=surma.conf kind=owner ",
            Some(
                "<3>wrong_permissions path=/etc/surma/surma.conf owner=64999 group=64999 \
                 mode=0640 expected_owner=0 expected_group=64997 expected_mode=0640",
            ),
        ),
        (
            || give_to(Path::new(CONFIG_DIR), AGENT_UID),
            "<3>input_error file=config_dir kind=owner ",
            Some(
                "<3>wrong_permissions path=/etc/surma owner=64999 group=64999 \
                 mode=0750 expected_owner=0 expected_group=64997 expected_mode=0750",
            ),
        ),
        (
            || set_group(&config_path("surma.conf"), 0),
            "<3>input_error file=surma.conf kind=group ",
            Some(
                "<3>wrong_permissions path=/etc/surma/surma.conf owner=0 group=0 \
                 mode=0640 expected_owner=0 expected_group=64997 expected_mode=0640",
            ),
        ),
        (
            || chmod(Path::new(CONFIG_DIR), 0o755),
            "<3>input_error file=config_dir kind=mode ",
            Some(
                "<3>wrong_permissions path=/etc/surma owner=0 group=64997 \
                 mode=0755 expected_owner=0 expected_group=64997 expected_mode=0750",
            ),
        ),
    ];
    for (fault, prefix, wrong) in cases {
        let env = Environment::new();
        fault();
        let log = failed_start(&env, &Start::correct(), "Configuration", 11);
        let errors: Vec<&str> = log
            .lines()
            .filter(|l| l.starts_with("<3>input_error "))
            .collect();
        assert_eq!(errors.len(), 1, "one input_error line; the log:\n{log}");
        assert!(errors[0].starts_with(prefix), "{prefix}; the log:\n{log}");
        match wrong {
            Some(wrong) => {
                let lines: Vec<&str> = log.lines().collect();
                let before = lines
                    .iter()
                    .position(|l| l.starts_with("<3>input_error "))
                    .and_then(|at| at.checked_sub(1))
                    .and_then(|i| lines.get(i));
                assert_eq!(
                    before,
                    Some(&wrong),
                    "the line before {prefix}; the log:\n{log}"
                );
                assert_eq!(count_line(&log, wrong), 1, "the log:\n{log}");
            }
            None => assert!(!has_event(&log, "wrong_permissions"), "the log:\n{log}"),
        }
        assert!(!has_line(&log, "<5>connected"), "the log:\n{log}");
        assert!(
            try_accept(env.listener()).is_none(),
            "a connection from a program that did not start"
        );
    }

    // A state directory that cannot be used does not stop the start (D7).
    let env = Environment::new();
    give_to(Path::new(STATE_DIR), 0);
    chmod(Path::new(STATE_DIR), 0o755);
    let mut agent = env.start_agent(&Start::correct());
    agent.wait_for_line("<4>saved_ruleset_unusable file=state_dir kind=owner errno=0");
    let mut side = HelperSide::new();
    side.connect(accept(env.listener(), WAIT_LIMIT));
    side.run_until(WAIT_LIMIT, "STARTUP_COMPLETE", |s| {
        s.count(OP_STARTUP_COMPLETE) >= 1
    });
    agent.assert_running();
    // That line is for `input_error` only (D7).
    let log = agent.log();
    assert!(!has_event(&log, "wrong_permissions"), "the log:\n{log}");
}

#[test]
#[ignore = "root in a private network namespace; see docs/development.md"]
fn whole_program_both_programs() {
    require_root();
    // Not a dependency (D11): the Helper is found where Cargo puts it.
    let built = Path::new(env!("CARGO_BIN_EXE_surma-agent"))
        .parent()
        .unwrap()
        .join("surma-helper");
    assert!(
        built.is_file(),
        "no {built:?}; build it with `cargo test --locked --no-run --workspace`"
    );
    let env = Environment::new();
    let program = env.temp().join("surma-helper");
    std::fs::copy(&built, &program).unwrap();
    chmod(&program, 0o755);

    let mut helper = env.start_helper();
    let mut agent = env.start_agent(&Start::correct());
    agent.wait_for_line(RESTORED);
    let log = agent.log();
    let first = log.lines().find(|line| {
        line.split_once('>')
            .is_some_and(|(_, t)| t.starts_with("answer "))
    });
    assert_eq!(first, Some(RESTORED), "the first answer; the log:\n{log}");
    let rules = table_listing();
    assert!(rules.contains("surma1 g=42 s=1 m=e"), "{rules}");
    assert!(rules.contains("skuid 64999"), "{rules}");

    // The new file is there before the Helper ends, so the next connection
    // cannot read the old one.
    save_ruleset("audit_mode");
    helper.assert_running();
    helper.child.kill().unwrap();
    helper.child.wait().unwrap();
    let mut helper = env.start_helper();

    agent.wait_for_within(Duration::from_secs(20), RELOADED, |line| line == RELOADED);
    agent.assert_running();
    helper.assert_running();
    let rules = table_listing();
    assert!(rules.contains("surma1 g=43 s=1 m=a"), "{rules}");
}
