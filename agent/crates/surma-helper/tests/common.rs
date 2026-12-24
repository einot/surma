//! Shared fixtures for the `surma-helper` tests (ADR 0005 D4, D5, D6, "Public
//! interfaces" and "Test plan"; spec §19, §24, §44 "Agent process tests").
//!
//! It provides the vector file loader, temporary directories, file modes,
//! FIFOs, `SOCK_SEQPACKET` sockets, the Network Agent's own logic as a client
//! and the guards of the tests that need a network namespace. Expected values
//! come from the spec and the ADR, never from the crate under test.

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
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, connect, listen, socket_with,
};
use surma_agent_core::{
    AgentLoop, Answer, ChannelIo, Client, ControllerConfig, HelperConfig, HelperInputs, Lost,
    Phase, Received, Saved, SavedRuleset,
};
use surma_agent_io::{Channel, Clock, random_bytes};
use surma_ipc::MAX_IPC_MESSAGE;
use surma_ipc::ruleset::{Family, PublicKey};
use surma_nft::{Address, Millis};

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
            let name = format!("surma-helper-{label}-{}-{n}", std::process::id());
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

// ---------------------------------------------------------------------------
// The namespace guard, the lock and nft
// ---------------------------------------------------------------------------

static LOCK: Mutex<()> = Mutex::new(());

/// Panics unless the only network interface of this process's network
/// namespace is `lo`, so that the tests can never flush a real host's
/// firewall. `/proc/self/net/dev` shows this namespace.
pub fn require_private_netns() {
    let dev = std::fs::read_to_string("/proc/self/net/dev").expect("read /proc/self/net/dev");
    let interfaces: Vec<&str> = dev
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim())
        .collect();
    assert_eq!(
        interfaces,
        ["lo"],
        "refusing to run: Tier 2 tests flush the nftables ruleset and need a private network \
         namespace whose only interface is lo"
    );
}

/// Called first by every test: the guard, then the lock (held for the whole
/// test), then an empty ruleset.
pub fn setup() -> MutexGuard<'static, ()> {
    require_private_netns();
    let lock = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let out = Command::new("nft")
        .args(["flush", "ruleset"])
        .output()
        .expect("nft must be installed: Tier 2 uses it as its oracle");
    assert!(out.status.success(), "nft flush ruleset failed");
    lock
}

pub fn table_exists() -> bool {
    Command::new("nft")
        .args(["list", "table", "inet", "surma"])
        .output()
        .expect("nft")
        .status
        .success()
}

// ---------------------------------------------------------------------------
// Sockets
// ---------------------------------------------------------------------------

/// A close-on-exec AF_UNIX, SOCK_SEQPACKET socket.
pub fn seqpacket(flags: SocketFlags) -> OwnedFd {
    let flags = flags | SocketFlags::CLOEXEC;
    socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap()
}

/// Bound to `path` and listening, and blocking, so that a test can see that
/// `Listener::new` changes that.
pub fn listening_socket(path: &Path) -> OwnedFd {
    let fd = seqpacket(SocketFlags::empty());
    bind(&fd, &SocketAddrUnix::new(path).unwrap()).unwrap();
    listen(&fd, 16).unwrap();
    fd
}

/// A non-blocking socket connected to `path`.
pub fn connect_to(path: &Path) -> OwnedFd {
    let fd = seqpacket(SocketFlags::NONBLOCK);
    connect(&fd, &SocketAddrUnix::new(path).unwrap()).unwrap();
    fd
}

// ---------------------------------------------------------------------------
// The Network Agent's side
// ---------------------------------------------------------------------------

pub struct ClientIo<'a> {
    pub channel: Channel,
    pub clock: &'a Clock,
}

impl ChannelIo for ClientIo<'_> {
    fn now(&mut self) -> Millis {
        self.clock.now()
    }

    fn recv(&mut self, buf: &mut [u8; MAX_IPC_MESSAGE]) -> Result<Received, u16> {
        self.channel.recv(buf)
    }

    fn send(&mut self, message: &[u8]) -> Result<(), u16> {
        self.channel.send(message)
    }
}

/// The Network Agent's own logic over one connection.
pub struct Agent<'a> {
    pub agent: AgentLoop,
    pub io: ClientIo<'a>,
    pub answers: Vec<Answer>,
}

impl<'a> Agent<'a> {
    pub fn connect(path: &Path, clock: &'a Clock, saved: Saved) -> Agent<'a> {
        let channel = Channel::new(connect_to(path));
        let client = Client::new(random_bytes().unwrap(), saved, clock.now()).unwrap();
        let mut agent = AgentLoop::new(clock.now());
        agent.connected(client);
        Agent {
            agent,
            io: ClientIo { channel, clock },
            answers: Vec::new(),
        }
    }

    /// `AgentLoop::turn`, then every answer into `answers`.
    pub fn turn(&mut self) -> Option<Lost> {
        let lost = self.agent.turn(&mut self.io);
        while let Some(answer) = self.agent.take_answer() {
            self.answers.push(answer);
        }
        lost
    }

    /// The client's phase, or None after the connection ended.
    pub fn phase(&self) -> Option<Phase> {
        self.agent.client().map(|client| client.phase())
    }

    /// Turns every 5 ms until Steady; at most 10 s; panics if the connection
    /// ends.
    pub fn run_to_steady(&mut self) {
        let start = Instant::now();
        while self.phase() != Some(Phase::Steady) {
            assert!(self.phase().is_some(), "the connection has ended");
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "not Steady after 10 s, in phase {:?}",
                self.phase()
            );
            if let Some(lost) = self.turn() {
                panic!("the connection ended: {lost:?}");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Turns every 10 ms for `duration`; panics if the connection ends.
    pub fn run_for(&mut self, duration: Duration) {
        let start = Instant::now();
        while start.elapsed() < duration {
            assert!(self.phase().is_some(), "the connection has ended");
            if let Some(lost) = self.turn() {
                panic!("the connection ended: {lost:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Receives until end of file or an error, every 5 ms, at most `limit`.
/// Returns how long it took. Panics when a message arrives or time runs out.
pub fn wait_for_end(channel: &mut Channel, limit: Duration) -> Duration {
    let start = Instant::now();
    let mut buf = [0u8; MAX_IPC_MESSAGE];
    loop {
        match channel.recv(&mut buf) {
            Ok(Received::Nothing) => {}
            Ok(Received::Closed) | Err(_) => return start.elapsed(),
            Ok(Received::Message { len, .. }) => {
                panic!("a message of {len} bytes while waiting for the end")
            }
        }
        assert!(
            start.elapsed() < limit,
            "the connection had not ended after {limit:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// Inputs for `serve`: controller 10.46.10.5 with ports 9443 and 9444, helper
/// as given, no failsafe, key 1 of the vector file, HOST_ID.
pub fn helper_inputs(helper: Option<HelperConfig>) -> HelperInputs {
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&[10, 46, 10, 5]);
    HelperInputs {
        controller: ControllerConfig {
            addresses: vec![Address {
                family: Family::Ipv4,
                addr,
            }],
            stream_port: 9443,
            enrollment_port: 9444,
        },
        helper,
        failsafe: None,
        keys: vec![(1, PublicKey::from_bytes(&vector_key(1)).unwrap())],
        host_id: Some(HOST_ID),
    }
}

/// Vector `minimal` as a saved ruleset.
pub fn saved_minimal() -> Saved {
    Saved::Present(SavedRuleset::new(file_of("minimal")).unwrap())
}
