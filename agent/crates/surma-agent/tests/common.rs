//! Shared fixtures for the `surma-agent` Tier 2 tests (ADR 0004 D15; spec
//! §44 "Agent process tests").
//!
//! It provides the vector file loader, temporary directories, file modes,
//! FIFOs and the test user's uid. Expected values come from the spec and the
//! ADR, never from the crate under test.
//!
//! For the tests of `serve` (ADR 0005, "Test plan") it also provides
//! `SOCK_SEQPACKET` sockets, the responses of spec §17 and the Firewall
//! Helper's own logic over a stand-in for the kernel.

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
use std::time::{Duration, Instant};

use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind, listen, socket_with,
};
use surma_agent_core::{
    BOOT_WAIT_DEFAULT, ChannelIo, Disconnect, HelperIo, HelperLoop, Notice, Received,
};
use surma_agent_io::{Channel, Clock};
use surma_ipc::ruleset::{DEFAULT_LIMITS, Family, PublicKey};
use surma_ipc::{Backend, Config, MAX_IPC_MESSAGE, Machine};
use surma_nft::{
    Address, ApplyFailure, Batch, Events, Host, HostConfig, Kernel, Millis, NftBackend, Observed,
    QueryError,
};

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
            let name = format!("surma-agent-{label}-{}-{n}", std::process::id());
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
// Sockets and messages
// ---------------------------------------------------------------------------

/// Operation bytes of spec §19.
pub const OP_HELLO: u8 = 0x01;
pub const OP_PING: u8 = 0x02;
pub const OP_GET_STATUS: u8 = 0x03;
pub const OP_SYNC_BEGIN: u8 = 0x10;
pub const OP_SYNC_COMMIT: u8 = 0x14;
pub const OP_STARTUP_COMPLETE: u8 = 0x20;

/// Close-on-exec, non-blocking, bound to `path`, listening with a backlog of 16.
pub fn listening_socket(path: &Path) -> OwnedFd {
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let fd = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap();
    bind(&fd, &SocketAddrUnix::new(path).unwrap()).unwrap();
    listen(&fd, 16).unwrap();
    fd
}

/// The next connection, non-blocking and close-on-exec. Tries every 5 ms,
/// panics after `limit`.
pub fn accept(listener: &OwnedFd, limit: Duration) -> Channel {
    let start = Instant::now();
    loop {
        if let Some(channel) = try_accept(listener) {
            return channel;
        }
        assert!(start.elapsed() < limit, "no connection after {limit:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// None if no connection is waiting now.
pub fn try_accept(listener: &OwnedFd) -> Option<Channel> {
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    loop {
        match accept_with(listener, flags) {
            Ok(fd) => return Some(Channel::new(fd)),
            Err(rustix::io::Errno::AGAIN) => return None,
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => panic!("accept failed: {e}"),
        }
    }
}

/// The next message, every 5 ms; panics after `limit`, at end of file or on an
/// error.
pub fn next_message(channel: &mut Channel, limit: Duration) -> Vec<u8> {
    let start = Instant::now();
    let mut buf = [0u8; MAX_IPC_MESSAGE];
    loop {
        match channel.recv(&mut buf) {
            Ok(Received::Nothing) => {}
            Ok(Received::Message { len, .. }) => return buf[..len].to_vec(),
            Ok(Received::Closed) => panic!("end of file while waiting for a message"),
            Err(errno) => panic!("errno {errno} while waiting for a message"),
        }
        assert!(start.elapsed() < limit, "no message after {limit:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A response to `request` (spec §17): byte 0 is `version`; operation | 0x80;
/// flags; the request's session ID and request ID; payload length; status,
/// reason, detail; no body.
pub fn response_to(request: &[u8], version: u8, status: u8) -> Vec<u8> {
    // Flags: a response always carries 0 (spec §17).
    let mut response = vec![version, request[1] | 0x80, 0, 0];
    // Session ID (16 bytes) and request ID (8 bytes).
    response.extend_from_slice(&request[4..28]);
    response.extend_from_slice(&4u16.to_le_bytes());
    // Status, reason 0, detail 0.
    response.extend_from_slice(&[status, 0, 0, 0]);
    response
}

// ---------------------------------------------------------------------------
// The Firewall Helper's side
// ---------------------------------------------------------------------------

/// A kernel with an absent table that accepts every batch.
struct StandInKernel;

impl Kernel for StandInKernel {
    fn generation(&mut self) -> Result<u32, QueryError> {
        Ok(77)
    }

    fn probe(&mut self, _batch: &Batch<'_>) -> Result<(), ApplyFailure> {
        Ok(())
    }

    fn apply(&mut self, _batch: &Batch<'_>) -> Result<(), ApplyFailure> {
        Ok(())
    }

    fn read_table(&mut self, out: &mut Observed) -> Result<(), QueryError> {
        *out = Observed::new();
        Ok(())
    }

    fn foreign_base_chains(&mut self) -> Result<u16, QueryError> {
        Ok(0)
    }

    fn drain_events(&mut self) -> Result<Events, QueryError> {
        Ok(Events {
            surma_touched: false,
            foreign_chains_touched: false,
            overrun: false,
            generation: None,
        })
    }
}

/// ENOTCONN.
const NOT_CONNECTED: u16 = 107;

struct SideIo {
    channel: Option<Channel>,
    clock: Clock,
    /// Messages received and not yet moved to `HelperSide::received`.
    received: Vec<Vec<u8>>,
}

impl ChannelIo for SideIo {
    fn now(&mut self) -> Millis {
        self.clock.now()
    }

    fn recv(&mut self, buf: &mut [u8; MAX_IPC_MESSAGE]) -> Result<Received, u16> {
        let channel = self.channel.as_mut().ok_or(NOT_CONNECTED)?;
        let result = channel.recv(buf);
        if let Ok(Received::Message { len, .. }) = &result {
            let message = buf.get(..*len).unwrap_or(&buf[..]);
            self.received.push(message.to_vec());
        }
        result
    }

    fn send(&mut self, message: &[u8]) -> Result<(), u16> {
        self.channel.as_mut().ok_or(NOT_CONNECTED)?.send(message)
    }
}

impl HelperIo for SideIo {
    fn notify(&mut self, _notice: Notice) -> Result<(), u16> {
        Ok(())
    }
}

/// The Firewall Helper's own logic over a stand-in for the kernel.
pub struct HelperSide {
    /// Every message received, in order, over all connections.
    pub received: Vec<Vec<u8>>,
    helper: HelperLoop<NftBackend<StandInKernel>>,
    io: SideIo,
}

#[allow(clippy::new_without_default)]
impl HelperSide {
    /// HelperLoop, Machine and NftBackend with HOST_ID, key 1 of the vector
    /// file, the default limits, no failsafe, an absent table.
    pub fn new() -> HelperSide {
        let mut controller = [0u8; 16];
        controller[..4].copy_from_slice(&[10, 46, 10, 5]);
        let host = Host::new(HostConfig {
            controller_addresses: vec![Address {
                family: Family::Ipv4,
                addr: controller,
            }],
            stream_port: 9443,
            enrollment_port: 9444,
            agent_uid: 64999,
            failsafe_ssh_from: None,
        })
        .unwrap();
        let backend = NftBackend::new(host, DEFAULT_LIMITS, StandInKernel).unwrap();
        let machine = Machine::new(Config {
            host_id: HOST_ID,
            keys: vec![(1, PublicKey::from_bytes(&vector_key(1)).unwrap())],
            limits: DEFAULT_LIMITS,
            failsafe_configured: false,
        });
        let clock = Clock::new();
        let started = clock.now();
        HelperSide {
            received: Vec::new(),
            helper: HelperLoop::new(machine, backend, true, started, BOOT_WAIT_DEFAULT),
            io: SideIo {
                channel: None,
                clock,
                received: Vec::new(),
            },
        }
    }

    /// HelperLoop::accepted with this connection.
    pub fn connect(&mut self, channel: Channel) {
        self.io.channel = Some(channel);
        let now = self.io.clock.now();
        self.helper.accepted(now);
    }

    pub fn is_connected(&self) -> bool {
        self.helper.is_connected()
    }

    /// One HelperLoop::turn without kernel events. When the connection ends,
    /// the channel is dropped. Panics on Err.
    pub fn turn(&mut self) -> Option<Disconnect> {
        let result = self.helper.turn(&mut self.io, false);
        self.received.append(&mut self.io.received);
        let ended = match result {
            Ok(ended) => ended,
            Err(exit) => panic!("the Helper's loop gave an exit: {exit:?}"),
        };
        if ended.is_some() {
            self.io.channel = None;
        }
        ended
    }

    /// Turns every 5 ms until `done`; panics after `limit` naming `what`, or
    /// if the connection ends.
    pub fn run_until(&mut self, limit: Duration, what: &str, done: impl Fn(&HelperSide) -> bool) {
        let start = Instant::now();
        while !done(self) {
            assert!(start.elapsed() < limit, "no {what} after {limit:?}");
            if let Some(ended) = self.turn() {
                panic!("the connection ended while waiting for {what}: {ended:?}");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Turns every 5 ms for `duration`; panics if the connection ends.
    pub fn run_for(&mut self, duration: Duration) {
        let start = Instant::now();
        while start.elapsed() < duration {
            if let Some(ended) = self.turn() {
                panic!("the connection ended: {ended:?}");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Drops the channel. Turns until the loop knows it has ended.
    pub fn close(&mut self) {
        self.io.channel = None;
        let start = Instant::now();
        while self.is_connected() {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "the loop still holds the connection 5 s after close"
            );
            if self.turn().is_none() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    /// Status::active_generation; 0 if nothing is held.
    pub fn generation(&mut self) -> u64 {
        self.helper.backend_mut().status().active_generation
    }

    /// How many received messages have this operation byte.
    pub fn count(&self, operation: u8) -> usize {
        self.received
            .iter()
            .filter(|message| message.get(1) == Some(&operation))
            .count()
    }
}
