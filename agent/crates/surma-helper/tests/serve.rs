//! The loop of `surma-helper`, `serve`, with a listening socket the test made
//! and the real kernel; the client is the Network Agent's own logic (ADR 0005
//! D4 "Accepting", D5, D6, D7 steps 5-8, "Behaviour per call", "Public
//! interfaces" `surma-helper`, and "Test plan", "the two programs together";
//! issue #29 step 3; spec §4, §16, §19, §41, §42).
//!
//! The ignored tests need `CAP_NET_ADMIN` in a fresh network namespace whose
//! only interface is `lo`, and `nft` as the oracle of the table's existence
//! (docs/development.md, "Tier 2 tests"). The others end before the first
//! netlink socket and need only Linux.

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
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::{
    Agent, TempDir, connect_to, helper_inputs, listening_socket, saved_minimal, setup,
    table_exists, wait_for_end,
};
use rustix::net::{Shutdown, shutdown};
use surma_agent_core::{
    Answer, Exit, HelperConfig, HelperInputs, NotifyTarget, Phase, Received, Saved,
};
use surma_agent_io::{Channel, Clock};
use surma_helper::{Listener, serve};
use surma_ipc::{MAX_IPC_MESSAGE, Operation, StartupReason};
use surma_nft::Millis;

/// The generation of vector `minimal`: the eight bytes after its host ID in
/// testdata/ruleset/vectors.txt are `2a00000000000000`.
const MINIMAL_GENERATION: u64 = 42;

const READY: &[u8] = b"READY=1";
const WATCHDOG: &[u8] = b"WATCHDOG=1";

// ---------------------------------------------------------------------------
// The notify socket
// ---------------------------------------------------------------------------

type Datagrams = Arc<Mutex<Vec<(Instant, Vec<u8>)>>>;

/// The test's notify socket. A thread takes every datagram off it at once, so
/// that its short queue never fills, and records when it arrived.
struct Notices {
    got: Datagrams,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Notices {
    fn bind(path: &Path) -> Notices {
        let socket = UnixDatagram::bind(path).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let got: Datagrams = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (sink, done) = (Arc::clone(&got), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 256];
            while !done.load(Ordering::SeqCst) {
                // An error is the read timeout or an interruption.
                if let Ok(len) = socket.recv(&mut buf) {
                    let entry = (Instant::now(), buf[..len].to_vec());
                    sink.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(entry);
                }
            }
        });
        Notices {
            got,
            stop,
            thread: Some(thread),
        }
    }

    fn all(&self) -> Vec<(Instant, Vec<u8>)> {
        self.got
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn count(&self, datagram: &[u8]) -> usize {
        self.all().iter().filter(|(_, d)| d == datagram).count()
    }

    /// Waits for `datagram` at or after position `from`; returns when it
    /// arrived. Panics after `limit`.
    fn wait_for(&self, datagram: &[u8], from: usize, limit: Duration) -> Instant {
        let start = Instant::now();
        loop {
            let all = self.all();
            if let Some((at, _)) = all.iter().skip(from).find(|(_, d)| d == datagram) {
                return *at;
            }
            assert!(
                start.elapsed() < limit,
                "no {:?} after {limit:?}; received {:?}",
                String::from_utf8_lossy(datagram),
                all.iter()
                    .map(|(_, d)| String::from_utf8_lossy(d).into_owned())
                    .collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Notices {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// ---------------------------------------------------------------------------
// The helper in a thread
// ---------------------------------------------------------------------------

/// `serve` in a thread, over a listening socket in a temporary directory.
/// Dropping it shuts the socket down and waits for the thread. Declare every
/// client after it, so that clients are closed first.
struct Helper {
    /// A second descriptor of the listening socket.
    socket: OwnedFd,
    path: PathBuf,
    exit: mpsc::Receiver<Exit>,
    thread: Option<JoinHandle<()>>,
    notices: Notices,
    /// Taken just before the `Clock` given to `serve` was made.
    before_clock: Instant,
    dir: TempDir,
}

impl Helper {
    /// `agent_uid` is the test's UID plus `uid_offset`. With `notify_bound`
    /// false, `NOTIFY_SOCKET` names a path where nothing exists.
    fn spawn(label: &str, uid_offset: u32, inputs: HelperInputs, notify_bound: bool) -> Helper {
        let dir = TempDir::new(label);
        let agent_uid = dir.uid() + uid_offset;
        let path = dir.path().join("helper.sock");
        let listening = listening_socket(&path);
        let socket = listening.try_clone().unwrap();
        let listener = Listener::new(listening, &path).unwrap();

        let notify_path = dir.path().join("notify.sock");
        let notices = if notify_bound {
            Notices::bind(&notify_path)
        } else {
            // Records nothing: the helper is given another path.
            Notices::bind(&dir.path().join("unused.sock"))
        };
        let target = NotifyTarget::Path(notify_path.as_os_str().as_bytes().to_vec());

        let (sender, exit) = mpsc::channel();
        let before_clock = Instant::now();
        let clock = Clock::new();
        let thread = std::thread::spawn(move || {
            let code = serve(listener, agent_uid, inputs, &target, clock);
            let _ = sender.send(code);
        });
        Helper {
            socket,
            path,
            exit,
            thread: Some(thread),
            notices,
            before_clock,
            dir,
        }
    }

    /// A helper with the usual inputs, returned once its loop runs: the first
    /// `WATCHDOG=1` is due at its start.
    fn running(label: &str, uid_offset: u32) -> Helper {
        let helper = Helper::spawn(label, uid_offset, helper_inputs(None), true);
        helper.notices.wait_for(WATCHDOG, 0, Duration::from_secs(5));
        helper
    }

    fn assert_still_running(&self) {
        let got = self.exit.try_recv();
        assert_eq!(got, Err(mpsc::TryRecvError::Empty), "serve returned");
    }

    fn wait_exit(&self, limit: Duration) -> Exit {
        match self.exit.recv_timeout(limit) {
            Ok(code) => code,
            Err(RecvTimeoutError::Timeout) => panic!("serve did not return within {limit:?}"),
            Err(RecvTimeoutError::Disconnected) => panic!("the thread of serve panicked"),
        }
    }

    /// Shuts the listening socket down and returns what `serve` returned. No
    /// client may be connected.
    fn stop(&self, how: Shutdown) -> Exit {
        self.assert_still_running();
        shutdown(&self.socket, how).expect("shutdown of the listening socket");
        self.wait_exit(Duration::from_secs(15))
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = shutdown(&self.socket, Shutdown::Both);
        let waited = self.exit.recv_timeout(Duration::from_secs(15));
        if waited == Err(RecvTimeoutError::Timeout) {
            // The thread cannot be joined; say so without a second panic.
            if std::thread::panicking() {
                eprintln!("serve did not return within 15 s of the shutdown");
                return;
            }
            panic!("serve did not return within 15 s of the shutdown");
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// ---------------------------------------------------------------------------
// Other pieces
// ---------------------------------------------------------------------------

/// A connection on which the test itself sends nothing.
fn silent_connection(path: &Path) -> Channel {
    Channel::new(connect_to(path))
}

/// `utime` + `stime` of this process, in ticks: the 12th and 13th fields after
/// the last `)` of `/proc/self/stat`.
fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let (_, rest) = stat.rsplit_once(')').unwrap();
    let fields: Vec<&str> = rest.split_whitespace().collect();
    fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
}

// ---------------------------------------------------------------------------
// With the kernel
// ---------------------------------------------------------------------------

/// D5: what the Helper holds outlives a connection, and the self-heal passes
/// run without one.
#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn commit_disconnect_repair_reconnect() {
    let _guard = setup();
    assert!(!table_exists(), "the namespace starts empty");
    let helper = Helper::running("serve-repair", 0);
    let clock = Clock::new();

    let mut first = Agent::connect(&helper.path, &clock, saved_minimal());
    first.run_to_steady();
    let commit = Answer {
        phase: Phase::Restore,
        operation: Operation::SyncCommit,
        status: 0,
        reason: 0,
        detail: 0,
    };
    assert_eq!(first.answers, [commit]);
    assert!(table_exists(), "the commit created the table");
    helper.notices.wait_for(READY, 0, Duration::from_secs(3));
    assert_eq!(helper.notices.count(READY), 1, "one READY=1");
    // D6: with the ruleset held and the client still connected. READY=1 came
    // with the commit, so a text after it is one of a held ruleset. The 4 s are
    // less than HEARTBEAT_TIMEOUT, so the silent client is not dropped.
    let ready = helper
        .notices
        .all()
        .iter()
        .position(|(_, d)| d == READY)
        .expect("READY=1 was received");
    helper.notices.wait_for(
        b"STATUS=protected, surma-agent connected",
        ready,
        Duration::from_secs(4),
    );

    let mark = helper.notices.all().len();
    drop(first);
    // D6: the status text says when the helper is in LISTENING again.
    helper.notices.wait_for(
        b"STATUS=protected, waiting for surma-agent",
        mark,
        Duration::from_secs(4),
    );

    let out = Command::new("nft")
        .args(["delete", "table", "inet", "surma"])
        .output()
        .expect("nft");
    assert!(
        out.status.success(),
        "nft delete table inet surma failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let deleted = Instant::now();
    while !table_exists() {
        assert!(
            deleted.elapsed() < Duration::from_secs(10),
            "the table was not repaired within 10 s with no client connected"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let mut second = Agent::connect(&helper.path, &clock, saved_minimal());
    second.run_to_steady();
    assert!(second.answers.is_empty(), "{:?}", second.answers);
    let held = second
        .agent
        .client()
        .expect("connected")
        .held()
        .expect("GET_STATUS was answered");
    assert_eq!(held.generation, MINIMAL_GENERATION);
    assert!(!held.failsafe_active);
    drop(second);

    assert_eq!(helper.stop(Shutdown::Both), Exit::ListenerFailed);
    assert_eq!(helper.notices.count(READY), 1, "READY=1 once in all");
}

/// D4: a listening socket whose receiving side alone was shut down ends the
/// Helper, although `accept` only says `EAGAIN` on some kernels.
#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn stop_on_receive_shutdown() {
    let _guard = setup();
    let helper = Helper::running("serve-read", 0);
    assert_eq!(helper.stop(Shutdown::Read), Exit::ListenerFailed);
}

/// D4 "Accepting" and "One peer at a time": the loop polls the listening socket
/// only while it may accept, so a waiting connection does not make it spin.
#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn second_connection_waits_without_spinning() {
    let _guard = setup();
    let helper = Helper::running("serve-second", 0);
    let clock = Clock::new();

    let mut a = Agent::connect(&helper.path, &clock, saved_minimal());
    a.run_to_steady();
    let mut b = Agent::connect(&helper.path, &clock, saved_minimal());
    assert_eq!(b.turn(), None, "B sends its HELLO");

    let mut buf = [0u8; MAX_IPC_MESSAGE];
    let ticks_before = cpu_ticks();
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1_500) {
        assert_eq!(a.turn(), None, "A stays connected");
        assert_eq!(
            b.io.channel.recv(&mut buf),
            Ok(Received::Nothing),
            "B is not served while A is connected"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let used = cpu_ticks() - ticks_before;
    // Measured over these 1.5 s on Linux aarch64: the correct loop used 0 ticks
    // (about 3 ms of run time), a spinning one 54 and 56 (about 0.55 s).
    assert!(used < 20, "{used} ticks of CPU in 1.5 s: the loop spins");
    assert_eq!(a.phase(), Some(Phase::Steady));

    drop(a);
    let closed = Instant::now();
    while b.phase() == Some(Phase::Hello) {
        assert!(
            closed.elapsed() < Duration::from_secs(3),
            "B's HELLO was not answered within 3 s after A closed"
        );
        assert_eq!(b.turn(), None);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(b.phase().is_some(), "B is still connected");
}

/// D4, D5: a peer that says nothing is dropped after `HEARTBEAT_TIMEOUT` (5 s).
#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn silent_connection_is_dropped() {
    let _guard = setup();
    let helper = Helper::running("serve-silent", 0);

    let start = Instant::now();
    let mut silent = silent_connection(&helper.path);
    wait_for_end(&mut silent, Duration::from_secs(8));
    let lasted = start.elapsed();
    assert!(
        lasted >= Duration::from_millis(4_500),
        "dropped already after {lasted:?}"
    );
    assert!(
        lasted <= Duration::from_secs(8),
        "dropped only after {lasted:?}"
    );
    drop(silent);
    helper.assert_still_running();

    let clock = Clock::new();
    let mut client = Agent::connect(&helper.path, &clock, saved_minimal());
    client.run_to_steady();
}

/// D4 "Accepting" step 1: a peer with another UID is closed, and the Helper
/// goes on accepting.
#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn other_uid_is_refused() {
    let _guard = setup();
    let helper = Helper::running("serve-uid", 1);

    for _ in 0..2 {
        let mut refused = silent_connection(&helper.path);
        wait_for_end(&mut refused, Duration::from_secs(2));
    }
    assert_eq!(helper.stop(Shutdown::Both), Exit::ListenerFailed);
}

/// D6: with nothing restored, `READY=1` is sent at the boot wait limit, here
/// 10 s, and the status text says that the host is unprotected.
#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn ready_at_the_boot_wait_limit() {
    let _guard = setup();
    let inputs = helper_inputs(Some(HelperConfig {
        boot_wait_limit: Millis(10_000),
    }));
    let helper = Helper::spawn("serve-limit", 0, inputs, true);

    // WATCHDOG=1 is due at 10 s too, so READY=1 is looked for by its text.
    let at = helper.notices.wait_for(READY, 0, Duration::from_secs(14));
    let after = at.duration_since(helper.before_clock);
    assert!(
        after >= Duration::from_secs(10),
        "READY=1 already after {after:?}"
    );
    assert!(
        after <= Duration::from_secs(13),
        "READY=1 only after {after:?}"
    );

    let all = helper.notices.all();
    let status = all
        .iter()
        .map(|(_, d)| d)
        .find(|d| d.starts_with(b"STATUS="))
        .expect("a status text before READY=1");
    assert!(
        status.starts_with(b"STATUS=UNPROTECTED"),
        "first status text: {:?}",
        String::from_utf8_lossy(status)
    );
    helper.assert_still_running();
}

/// D6 case 1 (spec §4): a Helper that finds the table present is ready at once,
/// before any client. It holds nothing, so the client reloads the saved ruleset
/// (D5, ADR 0004 D7), and `READY=1` is not sent again.
#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn restart_with_the_table_present() {
    let _guard = setup();
    assert!(!table_exists(), "the namespace starts empty");
    let clock = Clock::new();

    {
        let first = Helper::running("serve-restore", 0);
        let mut client = Agent::connect(&first.path, &clock, saved_minimal());
        client.run_to_steady();
        assert!(table_exists(), "the commit created the table");
        drop(client);
        assert_eq!(first.stop(Shutdown::Both), Exit::ListenerFailed);
    }
    assert!(table_exists(), "the table outlives the Helper");

    let second = Helper::spawn("serve-restart", 0, helper_inputs(None), true);
    // No client yet, and far less than the boot wait limit of 30 s.
    second.notices.wait_for(READY, 0, Duration::from_secs(3));

    // Taken before the connect: the text may arrive before the client has read
    // the answer to its commit. This Helper holds nothing until that commit, so
    // it has no such text of an earlier time (D6, the order of the texts).
    let connecting = second.notices.all().len();
    let mut client = Agent::connect(&second.path, &clock, saved_minimal());
    client.run_to_steady();
    let reload = Answer {
        phase: Phase::Reload,
        operation: Operation::SyncCommit,
        status: 0,
        reason: 0,
        detail: 0,
    };
    assert_eq!(client.answers, [reload]);
    // The 4 s are less than HEARTBEAT_TIMEOUT: the client stays connected.
    second.notices.wait_for(
        b"STATUS=protected, surma-agent connected",
        connecting,
        Duration::from_secs(4),
    );

    let mark = second.notices.all().len();
    drop(client);
    // This text follows the commit and the end of the connection, so a second
    // READY=1 for the commit would be here before it.
    second.notices.wait_for(
        b"STATUS=protected, waiting for surma-agent",
        mark,
        Duration::from_secs(4),
    );
    assert_eq!(second.notices.count(READY), 1, "READY=1 once");
}

/// D6 case 1: with nothing saved, `STARTUP_COMPLETE` makes the Helper ready,
/// and the host is shown as unprotected all the same.
#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn nothing_saved() {
    let _guard = setup();
    assert!(!table_exists(), "the namespace starts empty");
    let helper = Helper::running("serve-nothing", 0);
    // READY=1 is decided before WATCHDOG=1 is sent ("Behaviour per call").
    assert_eq!(helper.notices.count(READY), 0, "READY=1 before any client");

    let clock = Clock::new();
    let mut client = Agent::connect(&helper.path, &clock, Saved::Missing);
    client.run_to_steady();
    let complete = Answer {
        phase: Phase::StartupComplete(StartupReason::NoRuleset),
        operation: Operation::StartupComplete,
        status: 0,
        reason: 0,
        detail: 0,
    };
    assert_eq!(client.answers, [complete]);
    helper.notices.wait_for(READY, 0, Duration::from_secs(3));

    // Longer than STATUS_INTERVAL, so that a changed status text is sent.
    client.run_for(Duration::from_millis(1_500));
    let statuses: Vec<String> = helper
        .notices
        .all()
        .iter()
        .filter(|(_, d)| d.starts_with(b"STATUS="))
        .map(|(_, d)| String::from_utf8_lossy(d).into_owned())
        .collect();
    assert!(!statuses.is_empty(), "no status text");
    assert!(
        statuses.iter().all(|s| s.starts_with("STATUS=UNPROTECTED")),
        "{statuses:?}"
    );
    assert!(!table_exists(), "nothing was restored");
}

// ---------------------------------------------------------------------------
// Before the first netlink socket
// ---------------------------------------------------------------------------

/// D7 step 5 comes before step 6: unusable inputs are `Configuration`, also
/// when the notify socket is unusable too.
#[test]
fn no_controller_address_is_a_configuration_error() {
    for notify_bound in [true, false] {
        let mut inputs = helper_inputs(None);
        inputs.controller.addresses.clear();
        let helper = Helper::spawn("serve-noaddr", 0, inputs, notify_bound);
        assert_eq!(
            helper.wait_exit(Duration::from_secs(5)),
            Exit::Configuration,
            "notify socket bound: {notify_bound}"
        );
    }
}

/// D7 step 6: a notify socket that cannot be connected is `Environment`.
#[test]
fn a_missing_notify_socket_is_an_environment_error() {
    let helper = Helper::spawn("serve-nonotify", 0, helper_inputs(None), false);
    assert_eq!(helper.wait_exit(Duration::from_secs(5)), Exit::Environment);
}
