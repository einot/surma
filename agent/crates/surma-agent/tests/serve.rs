//! The Network Agent's loop, `surma_agent::serve` (ADR 0005 D4 "Connecting",
//! D5, D6 "Its own watchdog", D7 step 5, "Behaviour per call" (`Client`,
//! `AgentLoop`), "One turn of `serve`" and "Test plan"; spec §17, §41).
//!
//! `serve` runs in a thread of its own against a listening socket that the test
//! made, with the test's UID as the listener's UID and as both owners. The test
//! plays the Firewall Helper with `common::HelperSide`. `serve` never returns in
//! these tests, so its thread is not joined; it ends with the test process.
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

use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::{
    HelperSide, OP_GET_STATUS, OP_HELLO, OP_PING, OP_STARTUP_COMPLETE, OP_SYNC_BEGIN,
    OP_SYNC_COMMIT, TempDir, accept, file_of, listening_socket, make_dir, write_file,
};
use surma_agent::{Clock, Owners, Paths, serve};
use surma_agent_core::Exit;

/// The longest wait for anything that is expected to happen.
const LIMIT: Duration = Duration::from_secs(10);

/// The size of the header of spec §17.
const HEADER: usize = 30;

// ---------------------------------------------------------------------------
// The Network Agent in its thread
// ---------------------------------------------------------------------------

struct Agent {
    socket: PathBuf,
    state_dir: PathBuf,
    listener: OwnedFd,
    beat: Arc<AtomicU32>,
    thread: JoinHandle<()>,
    /// `/proc/<pid>/task/<tid>/stat` of the thread of `serve`.
    stat: PathBuf,
    /// Removed when the test ends.
    dir: TempDir,
}

impl Agent {
    /// `serve` in a new thread. `saved`: the vector in `ruleset.bin`, if any.
    fn start(label: &str, saved: Option<&str>) -> Agent {
        let dir = TempDir::new(label);
        let me = dir.uid();
        let socket = dir.path().join("h.sock");
        let config_dir = dir.path().join("etc");
        let state_dir = dir.path().join("var");
        make_dir(&config_dir, 0o755);
        make_dir(&state_dir, 0o700);
        let gid = std::fs::metadata(&state_dir).unwrap().gid();
        if let Some(name) = saved {
            save(&state_dir, name);
        }
        let listener = listening_socket(&socket);
        let beat = Arc::new(AtomicU32::new(0));
        let (sender, receiver) = mpsc::channel();

        let thread = {
            let socket = socket.clone();
            let beat = Arc::clone(&beat);
            let paths = Paths {
                config_dir,
                state_dir: state_dir.clone(),
            };
            std::thread::spawn(move || {
                let own = std::fs::read_link("/proc/thread-self").unwrap();
                sender
                    .send(Path::new("/proc").join(own).join("stat"))
                    .unwrap();
                let owners = Owners {
                    config_uid: me,
                    state_uid: me,
                    own_gid: gid,
                    shared_gid: gid,
                };
                let _exit: Exit = serve(&socket, me, &paths, &owners, &beat, Clock::new());
            })
        };
        let stat = receiver.recv_timeout(LIMIT).expect("the thread's path");

        Agent {
            socket,
            state_dir,
            listener,
            beat,
            thread,
            stat,
            dir,
        }
    }

    /// Accepts the next connection and gives it to `side`.
    fn connect(&self, side: &mut HelperSide) {
        side.connect(accept(&self.listener, LIMIT));
    }

    fn beat(&self) -> u32 {
        self.beat.load(Ordering::SeqCst)
    }

    /// The processor time of the thread of `serve`, `utime` + `stime`, in
    /// ticks.
    fn ticks(&self) -> u64 {
        let text = std::fs::read_to_string(&self.stat).unwrap();
        let (_, rest) = text.rsplit_once(')').unwrap();
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let utime: u64 = fields[11].parse().unwrap();
        let stime: u64 = fields[12].parse().unwrap();
        utime + stime
    }

    fn assert_running(&self) {
        assert!(!self.thread.is_finished(), "serve returned");
    }
}

/// Puts the vector's file in place of `ruleset.bin`: a new file, then a rename.
fn save(state_dir: &Path, name: &str) {
    let new = state_dir.join("ruleset.new");
    write_file(&new, &file_of(name), 0o600);
    std::fs::rename(&new, state_dir.join("ruleset.bin")).unwrap();
}

/// Turns `side` until it has received `n` messages with this operation in all.
fn wait_for(side: &mut HelperSide, operation: u8, n: usize, what: &str) {
    side.run_until(LIMIT, what, |s| s.count(operation) >= n);
}

/// How many of `messages` have this operation byte.
fn count(messages: &[Vec<u8>], operation: u8) -> usize {
    messages
        .iter()
        .filter(|message| message.get(1) == Some(&operation))
        .count()
}

/// Checks that `message` is a `HELLO` with request ID 1 and an all-zero session
/// ID in its header, and gives the session ID of its payload, which is not all
/// zero (spec §17, §19, §21).
fn hello_session(message: &[u8]) -> [u8; 16] {
    assert_eq!(message[1], OP_HELLO, "the first message is HELLO");
    assert_eq!(message.len(), HEADER + 18);
    assert_eq!(message[4..20], [0u8; 16], "the header's session ID");
    assert_eq!(message[20..28], 1u64.to_le_bytes(), "the request ID");
    let session: [u8; 16] = message[HEADER + 2..HEADER + 18].try_into().unwrap();
    assert_ne!(session, [0u8; 16], "the session ID is all zero");
    session
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// D5: the saved ruleset is restored. After the connection ends, the Network
/// Agent connects again after `RECONNECT_INTERVAL`, with a new session ID and
/// request IDs from 1, and a Helper that holds a ruleset is sent none.
#[test]
fn restores_then_reconnects_and_finds_it_held() {
    let agent = Agent::start("restore", Some("minimal"));
    let mut side = HelperSide::new();

    agent.connect(&mut side);
    wait_for(&mut side, OP_HELLO, 1, "HELLO");
    let first_beat = agent.beat();
    let first_session = hello_session(&side.received[0]);
    wait_for(&mut side, OP_SYNC_COMMIT, 1, "SYNC_COMMIT");
    assert_eq!(side.generation(), 42);

    let from = side.received.len();
    let closed_at = Instant::now();
    side.close();
    let channel = accept(&agent.listener, LIMIT);
    let waited = closed_at.elapsed();
    assert!(
        waited >= Duration::from_millis(900),
        "connected again after {waited:?}"
    );
    assert!(
        waited <= Duration::from_secs(4),
        "connected again only after {waited:?}"
    );

    side.connect(channel);
    side.run_until(LIMIT, "the second HELLO", |s| s.received.len() > from);
    let second_beat = agent.beat();
    let second_session = hello_session(&side.received[from]);
    assert_ne!(second_session, first_session, "the session ID was reused");
    assert!(
        second_beat > first_beat,
        "beat was {first_beat} at the first HELLO and {second_beat} at the second"
    );

    assert!(side.is_connected());
    side.run_for(Duration::from_secs(2));
    assert!(side.is_connected());

    let second = &side.received[from..];
    assert!(count(second, OP_GET_STATUS) >= 1, "no GET_STATUS");
    assert!(count(second, OP_PING) >= 1, "no PING");
    assert_eq!(count(second, OP_SYNC_BEGIN), 0);
    assert_eq!(count(second, OP_SYNC_COMMIT), 0);
    assert_eq!(count(second, OP_STARTUP_COMPLETE), 0);
    assert_eq!(side.generation(), 42);
    agent.assert_running();
}

/// D5: the saved ruleset is read from disk again before every connection. A
/// ruleset read only at the start would give generation 42 to the new Helper.
#[test]
fn the_file_is_read_again_before_every_connection() {
    let agent = Agent::start("reread", Some("minimal"));
    let mut first = HelperSide::new();
    agent.connect(&mut first);
    wait_for(&mut first, OP_SYNC_COMMIT, 1, "SYNC_COMMIT");
    assert_eq!(first.generation(), 42);

    save(&agent.state_dir, "audit_mode");
    first.close();

    let mut second = HelperSide::new();
    agent.connect(&mut second);
    wait_for(&mut second, OP_SYNC_COMMIT, 1, "SYNC_COMMIT");
    assert_eq!(second.generation(), 43);
    agent.assert_running();
}

/// D7: without a saved ruleset the Helper is told that nothing can be restored.
/// A file that appears later is offered on the next connection.
#[test]
fn nothing_saved_is_told() {
    let agent = Agent::start("nothing", None);
    let mut first = HelperSide::new();
    agent.connect(&mut first);
    wait_for(&mut first, OP_STARTUP_COMPLETE, 1, "STARTUP_COMPLETE");
    // A PING shows that the Network Agent is past the point at which it would
    // have sent another STARTUP_COMPLETE or a ruleset.
    wait_for(&mut first, OP_PING, 1, "PING");
    assert_eq!(first.count(OP_STARTUP_COMPLETE), 1);
    assert_eq!(first.count(OP_SYNC_BEGIN), 0);
    assert_eq!(first.generation(), 0);

    save(&agent.state_dir, "minimal");
    first.close();

    let mut second = HelperSide::new();
    agent.connect(&mut second);
    wait_for(&mut second, OP_SYNC_COMMIT, 1, "SYNC_COMMIT");
    assert_eq!(second.generation(), 42);
    agent.assert_running();
}

/// "Test plan": `serve` does not spin, with a connection in Steady and without
/// one. Its thread uses less than 20 ticks in 1.5 s, while `beat` shows that
/// the loop goes on turning.
#[test]
fn does_not_spin() {
    const WINDOW: Duration = Duration::from_millis(1_500);
    let mut agent = Agent::start("spin", Some("minimal"));
    let mut side = HelperSide::new();
    agent.connect(&mut side);
    wait_for(&mut side, OP_PING, 1, "PING");

    // (a) Connected and in Steady.
    assert!(side.is_connected());
    let beat = agent.beat();
    let ticks = agent.ticks();
    side.run_for(WINDOW);
    let used = agent.ticks() - ticks;
    let turned = agent.beat();
    assert!(side.is_connected());
    assert!(used < 20, "{used} ticks in {WINDOW:?} while connected");
    assert!(turned > beat, "beat stayed at {beat} while connected");

    // (b) No socket file. It is removed before the connection is closed, so
    // that no attempt after the end of the connection can succeed.
    std::fs::remove_file(&agent.socket).unwrap();
    side.close();
    std::thread::sleep(Duration::from_millis(200));
    let beat = agent.beat();
    let ticks = agent.ticks();
    std::thread::sleep(WINDOW);
    let used = agent.ticks() - ticks;
    let turned = agent.beat();
    assert!(used < 20, "{used} ticks in {WINDOW:?} without a socket");
    assert!(turned > beat, "beat stayed at {beat} without a socket");
    agent.assert_running();

    // The attempts went on: a new socket at the path is connected to.
    agent.listener = listening_socket(&agent.socket);
    let mut next = HelperSide::new();
    agent.connect(&mut next);
    wait_for(&mut next, OP_HELLO, 1, "HELLO");
    agent.assert_running();
}
