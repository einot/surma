//! `surma_agent::serve` in a process of its own: what it tells systemd, the
//! lines it logs, and the descriptors it keeps (ADR 0005 D4 "Connecting", D5
//! "Version mismatch", D6 "The Network Agent tells systemd nothing" (U11),
//! D7 "Log lines", "One turn of `serve`" and "Test plan"; ADR 0004 D10; spec
//! §17, §25).
//!
//! Each test starts this executable again. The child calls `serve`, which
//! never returns, and writes its standard error to a file. The parent plays the
//! Firewall Helper. The tests run one at a time.
//!
//! The stand-in kernel of `HelperSide` keeps no table, so only the messages and
//! `generation()` are judged, never `protected`, `drift_detected` or
//! `restore_count`.
//!
//! Every test is ordinary: it needs Linux and nothing else.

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
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicU32;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use common::{
    HelperSide, OP_HELLO, OP_PING, TempDir, accept, file_of, listening_socket, make_dir,
    next_message, response_to, try_accept, write_file,
};
use surma_agent::{Channel, Clock, Owners, Paths, serve};
use surma_agent_core::Received;
use surma_ipc::MAX_IPC_MESSAGE;

/// Set for the child only, and the paths and numbers it is given.
const CHILD: &str = "SURMA_AGENT_TEST_CHILD";
const SOCKET: &str = "SURMA_AGENT_TEST_SOCKET";
const CONFIG_DIR: &str = "SURMA_AGENT_TEST_CONFIG_DIR";
const STATE_DIR: &str = "SURMA_AGENT_TEST_STATE_DIR";
const OWN_UID: &str = "SURMA_AGENT_TEST_OWN_UID";
const LISTENER_UID: &str = "SURMA_AGENT_TEST_LISTENER_UID";

/// The longest wait for anything that is expected to happen.
const LIMIT: Duration = Duration::from_secs(10);

/// How long a cause must have repeated before a line that must come once is
/// counted.
const REPEATED: Duration = Duration::from_secs(3);

static LOCK: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// The child
// ---------------------------------------------------------------------------

fn variable(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

fn number(name: &str) -> u32 {
    std::env::var(name).unwrap().parse().unwrap()
}

/// The child's part of every test: `serve`, which must not return.
fn child_main() -> ! {
    // Only `sends_systemd_nothing` sets it: the control datagram shows that a
    // message from this process would arrive.
    if let Some(path) = std::env::var_os("NOTIFY_SOCKET") {
        let socket = UnixDatagram::unbound().unwrap();
        socket.send_to(b"control", path).unwrap();
    }
    let paths = Paths {
        config_dir: variable(CONFIG_DIR),
        state_dir: variable(STATE_DIR),
    };
    let me = number(OWN_UID);
    // The parent made the state directory, so its group is the test user's.
    let gid = std::fs::metadata(variable(STATE_DIR)).unwrap().gid();
    let owners = Owners {
        config_uid: me,
        state_uid: me,
        own_gid: gid,
        shared_gid: gid,
    };
    let beat = AtomicU32::new(0);
    let exit = serve(
        &variable(SOCKET),
        number(LISTENER_UID),
        &paths,
        &owners,
        &beat,
        Clock::new(),
    );
    panic!("serve returned {exit:?}");
}

// ---------------------------------------------------------------------------
// The parent
// ---------------------------------------------------------------------------

/// The directories of one test. The lock is the last field, so it is released
/// after the directory is gone.
struct Fixture {
    dir: TempDir,
    _lock: MutexGuard<'static, ()>,
}

impl Fixture {
    fn new(label: &str) -> Fixture {
        let lock = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = TempDir::new(label);
        make_dir(&dir.path().join("etc"), 0o755);
        make_dir(&dir.path().join("var"), 0o700);
        Fixture { dir, _lock: lock }
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("h.sock")
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("var")
    }

    fn listen(&self) -> OwnedFd {
        listening_socket(&self.socket())
    }

    /// The test `name` of this executable as the child, with `listener_uid`
    /// and, if given, `NOTIFY_SOCKET`.
    fn spawn(&self, name: &str, listener_uid: u32, notify: Option<&Path>) -> Proc {
        let output = self.dir.path().join("child.log");
        let file = File::create(&output).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .env(SOCKET, self.socket())
            .env(CONFIG_DIR, self.dir.path().join("etc"))
            .env(STATE_DIR, self.state_dir())
            .env(OWN_UID, self.dir.uid().to_string())
            .env(LISTENER_UID, listener_uid.to_string())
            .env_remove("NOTIFY_SOCKET")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(file);
        if let Some(path) = notify {
            command.env("NOTIFY_SOCKET", path);
        }
        let child = command.spawn().unwrap();
        Proc { child, output }
    }
}

/// The child and the file its standard error goes to. Ended when dropped.
struct Proc {
    child: Child,
    output: PathBuf,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Proc {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.output).unwrap_or_default()
    }

    /// The complete lines of the log.
    fn lines(&self) -> Vec<String> {
        self.log()
            .split_inclusive('\n')
            .filter_map(|line| line.strip_suffix('\n'))
            .map(str::to_string)
            .collect()
    }

    fn count(&self, text: &str) -> usize {
        self.lines().iter().filter(|line| *line == text).count()
    }

    /// Waits until the complete line `text` is in the log `n` times.
    fn wait_for_lines(&mut self, text: &str, n: usize) {
        let start = Instant::now();
        loop {
            // Asked before the log is read: a process that had ended by now
            // has written all it ever will.
            let ended = self.child.try_wait().unwrap();
            if self.count(text) >= n {
                return;
            }
            assert!(
                ended.is_none(),
                "the child ended ({ended:?}) without {n} of {text}; its log:\n{}",
                self.log()
            );
            assert!(
                start.elapsed() < LIMIT,
                "no {n} of {text} after {LIMIT:?}; the log:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for_line(&mut self, text: &str) {
        self.wait_for_lines(text, 1);
    }

    fn assert_running(&mut self) {
        let ended = self.child.try_wait().unwrap();
        assert!(
            ended.is_none(),
            "the child ended ({ended:?}); its log:\n{}",
            self.log()
        );
    }

    /// The number of entries in `/proc/<pid>/fd`.
    fn descriptors(&self) -> usize {
        std::fs::read_dir(format!("/proc/{}/fd", self.child.id()))
            .unwrap()
            .count()
    }
}

/// Waits for the end of the connection; a message on it is a failure.
fn end_without_message(channel: &mut Channel) {
    let start = Instant::now();
    let mut buf = [0u8; MAX_IPC_MESSAGE];
    loop {
        match channel.recv(&mut buf) {
            Ok(Received::Nothing) => {}
            Ok(Received::Closed) => return,
            Ok(Received::Message { len, .. }) => panic!("a message of {len} bytes"),
            Err(errno) => panic!("errno {errno} while waiting for the end"),
        }
        assert!(start.elapsed() < LIMIT, "no end after {LIMIT:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Drops `held`, then takes connections, each dropped at once, for at least
/// `REPEATED` and at least two of them. The last one is returned open: what the
/// Network Agent did before it connected has been done.
fn cycle(listener: &OwnedFd, held: Option<Channel>) -> Channel {
    drop(held);
    let start = Instant::now();
    let mut channel = accept(listener, LIMIT);
    let mut connections = 1;
    while connections < 2 || start.elapsed() < REPEATED {
        drop(channel);
        channel = accept(listener, LIMIT);
        connections += 1;
    }
    channel
}

/// Turns `side` until it has received one more `PING` than it had.
fn next_ping(side: &mut HelperSide) {
    let before = side.count(OP_PING);
    side.run_until(LIMIT, "PING", |s| s.count(OP_PING) > before);
}

/// Puts `bytes` in place of `ruleset.bin`: a new file, then a rename.
fn save(state_dir: &Path, bytes: &[u8]) {
    let new = state_dir.join("ruleset.new");
    write_file(&new, bytes, 0o600);
    std::fs::rename(&new, state_dir.join("ruleset.bin")).unwrap();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// D6, U11: the Network Agent sends systemd nothing, through Steady, a time
/// longer than `BEAT_INTERVAL` and a second connection.
#[test]
fn sends_systemd_nothing() {
    if std::env::var_os(CHILD).is_some() {
        child_main();
    }
    let fixture = Fixture::new("notify");
    let notify_path = fixture.dir.path().join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    notify.set_nonblocking(true).unwrap();
    let listener = fixture.listen();
    let mut child = fixture.spawn(
        "sends_systemd_nothing",
        fixture.dir.uid(),
        Some(&notify_path),
    );

    let mut side = HelperSide::new();
    side.connect(accept(&listener, LIMIT));
    next_ping(&mut side);
    assert!(side.is_connected());
    side.run_for(Duration::from_secs(11));
    assert!(side.is_connected());

    let hellos = side.count(OP_HELLO);
    side.close();
    side.connect(accept(&listener, LIMIT));
    side.run_until(LIMIT, "the second HELLO", |s| s.count(OP_HELLO) > hellos);
    child.assert_running();

    let mut received = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match notify.recv(&mut buffer) {
            Ok(n) => received.push(buffer[..n].to_vec()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("the notify socket: {e}"),
        }
    }
    assert_eq!(received, [b"control".to_vec()]);
}

/// D4: a failed connect is logged once, although it is tried every second. D7,
/// A25: the saved ruleset is read, and its outcome logged, before a connect,
/// also one that then fails, and the line is not repeated while the outcome
/// stays the same.
#[test]
fn logs_a_failed_connect_once() {
    if std::env::var_os(CHILD).is_some() {
        child_main();
    }
    const MISSING: &str = "<5>saved_ruleset_missing";
    let fixture = Fixture::new("connect");
    let mut child = fixture.spawn("logs_a_failed_connect_once", fixture.dir.uid(), None);
    let line = "<4>connect_failed errno=2";
    child.wait_for_line(line);
    let lines = child.lines();
    let missing = lines.iter().position(|l| l == MISSING);
    let failed = lines.iter().position(|l| l == line);
    assert!(
        missing.is_some() && missing < failed,
        "no {MISSING} before {line}; the log:\n{}",
        child.log()
    );
    std::thread::sleep(REPEATED);
    child.assert_running();
    assert_eq!(child.count(line), 1, "the log:\n{}", child.log());
    assert_eq!(child.count(MISSING), 1, "the log:\n{}", child.log());

    let _listener = fixture.listen();
    child.wait_for_line("<5>connected");
    assert_eq!(child.count(line), 1, "the log:\n{}", child.log());
    assert_eq!(child.count(MISSING), 1, "the log:\n{}", child.log());
}

/// D7 "A saved ruleset that cannot be used": the line is written when the
/// outcome differs from that of the read before. A usable file ends the
/// comparison: the next failure is logged again, also the same one as before
/// that file.
#[test]
fn logs_the_saved_ruleset_when_it_changes() {
    if std::env::var_os(CHILD).is_some() {
        child_main();
    }
    const MISSING: &str = "<5>saved_ruleset_missing";
    const MALFORMED: &str = "<4>saved_ruleset_unusable file=ruleset.bin kind=malformed errno=0";
    let fixture = Fixture::new("saved");
    let state_dir = fixture.state_dir();
    let listener = fixture.listen();
    let mut child = fixture.spawn(
        "logs_the_saved_ruleset_when_it_changes",
        fixture.dir.uid(),
        None,
    );

    let held = cycle(&listener, None);
    assert_eq!(child.count(MISSING), 1, "the log:\n{}", child.log());

    save(&state_dir, b"not a ruleset");
    let held = cycle(&listener, Some(held));
    assert_eq!(child.count(MALFORMED), 1, "the log:\n{}", child.log());
    assert_eq!(child.count(MISSING), 1, "the log:\n{}", child.log());

    save(&state_dir, &file_of("minimal"));
    let held = cycle(&listener, Some(held));
    assert_eq!(child.count(MALFORMED), 1, "the log:\n{}", child.log());
    assert_eq!(child.count(MISSING), 1, "the log:\n{}", child.log());

    // The usable file ended the comparison, so the same failure as before it
    // is logged again.
    save(&state_dir, b"not a ruleset");
    let held = cycle(&listener, Some(held));
    assert_eq!(child.count(MALFORMED), 2, "the log:\n{}", child.log());
    assert_eq!(child.count(MISSING), 1, "the log:\n{}", child.log());

    std::fs::remove_file(state_dir.join("ruleset.bin")).unwrap();
    let _held = cycle(&listener, Some(held));
    assert_eq!(child.count(MISSING), 2, "the log:\n{}", child.log());
    assert_eq!(child.count(MALFORMED), 2, "the log:\n{}", child.log());
    child.assert_running();
}

/// D7 "Log lines": `connection_ended`, and the answer that ends an exchange
/// comes before it.
#[test]
fn logs_the_end_of_a_connection() {
    if std::env::var_os(CHILD).is_some() {
        child_main();
    }
    const CLOSED: &str = "<4>connection_ended reason=closed errno=0";
    const ANSWER: &str = "<3>answer phase=hello operation=HELLO status=7 reason=0 detail=0";
    const BAD: &str = "<4>connection_ended reason=bad_response errno=0";
    let fixture = Fixture::new("ended");
    let listener = fixture.listen();
    let mut child = fixture.spawn("logs_the_end_of_a_connection", fixture.dir.uid(), None);

    // Closed after a PING: nothing of the Network Agent's is left unread, which
    // would give it a receive error instead of the end of file.
    let mut side = HelperSide::new();
    side.connect(accept(&listener, LIMIT));
    next_ping(&mut side);
    side.close();
    child.wait_for_line(CLOSED);

    let mut channel = accept(&listener, LIMIT);
    let hello = next_message(&mut channel, LIMIT);
    assert_eq!(hello[1], OP_HELLO);
    channel.send(&response_to(&hello, 1, 7)).unwrap();
    child.wait_for_line(BAD);

    let lines = child.lines();
    let answer = lines.iter().position(|line| line == ANSWER);
    let ended = lines.iter().position(|line| line == BAD);
    assert!(
        answer.is_some() && answer < ended,
        "no {ANSWER} before {BAD}; the log:\n{}",
        child.log()
    );
    child.assert_running();
}

/// D5 "Version mismatch": its own line, no `connection_ended`, and no new
/// connection at once. The end of the connection and the mismatch line are the
/// events after which the absent line is judged, and 3 s have passed since. The
/// retry after `VERSION_RETRY_INTERVAL` (60 s) is tested in
/// `surma-agent-core/tests/agent_loop.rs`.
#[test]
fn logs_another_protocol_version() {
    if std::env::var_os(CHILD).is_some() {
        child_main();
    }
    const MISMATCH: &str = "<3>helper_version_mismatch";
    let fixture = Fixture::new("version");
    let listener = fixture.listen();
    let mut child = fixture.spawn("logs_another_protocol_version", fixture.dir.uid(), None);

    let mut channel = accept(&listener, LIMIT);
    let hello = next_message(&mut channel, LIMIT);
    assert_eq!(hello[1], OP_HELLO);
    channel.send(&response_to(&hello, 2, 0)).unwrap();
    end_without_message(&mut channel);
    child.wait_for_line(MISMATCH);

    let start = Instant::now();
    while start.elapsed() < REPEATED {
        assert!(
            try_accept(&listener).is_none(),
            "connected again after {:?}",
            start.elapsed()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    assert!(
        !child
            .lines()
            .iter()
            .any(|line| line.starts_with("<4>connection_ended ")),
        "the log:\n{}",
        child.log()
    );
    assert_eq!(child.count(MISMATCH), 1, "the log:\n{}", child.log());
    assert_eq!(child.count("<5>connected"), 1, "the log:\n{}", child.log());
    child.assert_running();
}

/// D4 "Connecting": a listener that is not the expected user's gets no message,
/// and that is logged once.
#[test]
fn logs_a_wrong_listener() {
    if std::env::var_os(CHILD).is_some() {
        child_main();
    }
    let fixture = Fixture::new("listener");
    let me = fixture.dir.uid();
    let listener = fixture.listen();
    let mut child = fixture.spawn("logs_a_wrong_listener", me + 1, None);
    let line = format!("<3>wrong_listener uid={me}");

    let mut first = accept(&listener, LIMIT);
    end_without_message(&mut first);
    let start = Instant::now();
    while start.elapsed() < REPEATED {
        let mut channel = accept(&listener, LIMIT);
        end_without_message(&mut channel);
    }
    // One more: the lines of all attempts before it have been written.
    let mut last = accept(&listener, LIMIT);
    end_without_message(&mut last);

    child.wait_for_line(&line);
    assert_eq!(child.count(&line), 1, "the log:\n{}", child.log());
    assert_eq!(child.count("<5>connected"), 0, "the log:\n{}", child.log());
    child.assert_running();
}

/// D4, D5: the descriptor of a connection that has ended is closed.
#[test]
fn keeps_no_old_descriptor() {
    if std::env::var_os(CHILD).is_some() {
        child_main();
    }
    let fixture = Fixture::new("fds");
    let listener = fixture.listen();
    let mut child = fixture.spawn("keeps_no_old_descriptor", fixture.dir.uid(), None);

    let mut side = HelperSide::new();
    side.connect(accept(&listener, LIMIT));
    next_ping(&mut side);
    assert!(side.is_connected());
    let first = child.descriptors();

    for _ in 0..5 {
        side.close();
        side.connect(accept(&listener, LIMIT));
        next_ping(&mut side);
    }
    assert!(side.is_connected());
    assert_eq!(child.descriptors(), first);
    child.assert_running();
}
