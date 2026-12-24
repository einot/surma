//! A startup against the real kernel (ADR 0004 D3 steps 6-8, D5, D6, D7, D15
//! Tier 2; ADR 0005 "Behaviour per call" and "Implementation steps"; spec §4,
//! §42, §44 "Agent process tests"): `HelperLoop` and `Client` driven turn by
//! turn by `combined_step`, over a real `NetlinkKernel`, a real socketpair and a
//! real `NftBackend`.
//!
//! Every test needs `CAP_NET_ADMIN` in a fresh network namespace whose only
//! interface is `lo`, and `nft` as the oracle of the table's existence. Run
//! with `cargo test -p surma-agent -- --include-ignored` as in
//! docs/development.md, "Tier 2 tests".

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

use std::process::Command;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use common::{file_of, vector_key};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use surma_agent::{Channel, Clock, channel_pair, session_id};
use surma_agent_core::{
    Answer, BOOT_WAIT_DEFAULT, ChannelIo, Client, Exit, HelperIo, HelperLoop, Notice, Phase,
    Received, Saved, SavedRuleset, ServiceStatus, combined_step,
};
use surma_ipc::ruleset::{DEFAULT_LIMITS, Family, PublicKey};
use surma_ipc::{Config, MAX_IPC_MESSAGE, Machine, Operation, StartupReason};
use surma_nft::{Address, Host, HostConfig, Millis, NetlinkKernel, NftBackend, max_batch_len};
use surma_nlsock::NetlinkSocket;

// ---------------------------------------------------------------------------
// The namespace guard, the lock and nft
// ---------------------------------------------------------------------------

static LOCK: Mutex<()> = Mutex::new(());

/// Panics unless the only network interface of this process's network
/// namespace is `lo`, so that the tests can never flush a real host's
/// firewall. `/proc/self/net/dev` shows this namespace.
fn require_private_netns() {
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
fn setup() -> MutexGuard<'static, ()> {
    require_private_netns();
    let lock = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let out = Command::new("nft")
        .args(["flush", "ruleset"])
        .output()
        .expect("nft must be installed: Tier 2 uses it as its oracle");
    assert!(out.status.success(), "nft flush ruleset failed");
    lock
}

fn table_exists() -> bool {
    Command::new("nft")
        .args(["list", "table", "inet", "surma"])
        .output()
        .expect("nft")
        .status
        .success()
}

// ---------------------------------------------------------------------------
// The pieces of a startup
// ---------------------------------------------------------------------------

type Kern = NetlinkKernel<NetlinkSocket, NetlinkSocket>;
type Live = NftBackend<Kern>;

fn v4(a: [u8; 4]) -> Address {
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&a);
    Address {
        family: Family::Ipv4,
        addr,
    }
}

fn v6(groups: [u16; 8]) -> Address {
    let mut addr = [0u8; 16];
    for (chunk, g) in addr.chunks_mut(2).zip(groups) {
        chunk.copy_from_slice(&g.to_be_bytes());
    }
    Address {
        family: Family::Ipv6,
        addr,
    }
}

/// Controllers 10.46.10.5 and 2001:db8:46:10::5, ports 9443 and 9444, the
/// test user as the agent, no failsafe.
fn host(agent_uid: u32) -> Host {
    Host::new(HostConfig {
        controller_addresses: vec![
            v4([10, 46, 10, 5]),
            v6([0x2001, 0x0db8, 0x0046, 0x0010, 0, 0, 0, 5]),
        ],
        stream_port: 9443,
        enrollment_port: 9444,
        agent_uid,
        failsafe_ssh_from: None,
    })
    .unwrap()
}

/// The "Common setup" of spec §24: the host ID of vector `minimal`, key 1,
/// the default limits, no failsafe.
fn config() -> Config {
    Config {
        host_id: [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ],
        keys: vec![(1, PublicKey::from_bytes(&vector_key(1)).unwrap())],
        limits: DEFAULT_LIMITS,
        failsafe_configured: false,
    }
}

fn saved_minimal() -> Saved {
    Saved::Present(SavedRuleset::new(file_of("minimal")).unwrap())
}

fn backend(agent_uid: u32) -> Live {
    let size = max_batch_len(DEFAULT_LIMITS, &host(agent_uid));
    let command = NetlinkSocket::command(size).unwrap();
    let events = NetlinkSocket::events().unwrap();
    let kernel = NetlinkKernel::new(command, events, DEFAULT_LIMITS, &host(agent_uid));
    NftBackend::new(host(agent_uid), DEFAULT_LIMITS, kernel).unwrap()
}

/// The helper's end: its channel, the shared clock and the recorded notices.
struct HIo<'a> {
    channel: Channel,
    clock: &'a Clock,
    notices: Vec<Notice>,
    /// Whether `table inet surma` existed when the first READY was recorded.
    table_at_ready: Option<bool>,
}

impl ChannelIo for HIo<'_> {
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

impl HelperIo for HIo<'_> {
    fn notify(&mut self, notice: Notice) -> Result<(), u16> {
        // Probed at the moment READY is recorded, before `notify` returns, so
        // that READY coming after the commit is tested within one step too.
        if notice == Notice::Ready && self.table_at_ready.is_none() {
            self.table_at_ready = Some(table_exists());
        }
        self.notices.push(notice);
        Ok(())
    }
}

/// The client's end: its channel and the shared clock.
struct CIo<'a> {
    channel: Channel,
    clock: &'a Clock,
}

impl ChannelIo for CIo<'_> {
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

/// Whether the event socket has anything queued (D6 step 3, with a timeout of
/// 0: the tests do not wait for events).
fn events_ready(socket: &NetlinkSocket) -> bool {
    let mut fds = [PollFd::new(socket, PollFlags::IN)];
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let ready = poll(&mut fds, Some(&zero)).unwrap();
    ready > 0 && !fds[0].revents().is_empty()
}

/// One process's worth of helper and client over one socketpair.
struct Session<'a> {
    helper: HelperLoop<Live>,
    client: Client,
    hio: HIo<'a>,
    cio: CIo<'a>,
    answers: Vec<Answer>,
    steps: usize,
}

impl<'a> Session<'a> {
    fn start(clock: &'a Clock, agent_uid: u32, saved: Saved) -> Session<'a> {
        let machine = Machine::new(config());
        let helper = HelperLoop::new(
            machine,
            backend(agent_uid),
            true,
            clock.now(),
            BOOT_WAIT_DEFAULT,
        );
        let (helper_end, client_end) = channel_pair().unwrap();
        let client = Client::new(session_id().unwrap(), saved, clock.now()).unwrap();
        Session {
            helper,
            client,
            hio: HIo {
                channel: helper_end,
                clock,
                notices: Vec::new(),
                table_at_ready: None,
            },
            cio: CIo {
                channel: client_end,
                clock,
            },
            answers: Vec::new(),
            steps: 0,
        }
    }

    /// One `combined_step`, then every answer the client holds.
    fn step(&mut self) -> Result<(), Exit> {
        let ready = events_ready(self.helper.backend().kernel().event_socket());
        let result = combined_step(
            &mut self.helper,
            &mut self.client,
            &mut self.hio,
            &mut self.cio,
            ready,
        );
        self.steps += 1;
        while let Some(answer) = self.client.take_answer() {
            self.answers.push(answer);
        }
        result
    }

    fn readies(&self) -> usize {
        let notices = &self.hio.notices;
        notices.iter().filter(|n| **n == Notice::Ready).count()
    }

    /// Steps until the client is Steady, at most 10 seconds.
    fn run_to_steady(&mut self) {
        let start = Instant::now();
        while self.client.phase() != Phase::Steady {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "not Steady after 10 s, in phase {:?} after {} steps",
                self.client.phase(),
                self.steps
            );
            assert_eq!(self.step(), Ok(()), "step {}", self.steps + 1);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The text of the latest status notice.
    fn latest_status(&self) -> Option<ServiceStatus> {
        self.hio.notices.iter().rev().find_map(|n| match n {
            Notice::Status(status) => Some(*status),
            _ => None,
        })
    }

    /// Goes on stepping until the latest status notice is `AgentConnected`, at
    /// most 5 seconds. A changed text is sent at most once per second.
    fn run_to_agent_connected(&mut self) {
        let start = Instant::now();
        while self.latest_status() != Some(ServiceStatus::AgentConnected) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "after 5 s the latest status is {:?}",
                self.latest_status()
            );
            assert_eq!(self.step(), Ok(()), "step {}", self.steps + 1);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Goes on stepping for `duration`, every step Ok.
    fn step_for(&mut self, duration: Duration) {
        let start = Instant::now();
        while start.elapsed() < duration {
            assert_eq!(self.step(), Ok(()), "step {}", self.steps + 1);
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn answer(phase: Phase, operation: Operation) -> Answer {
    Answer {
        phase,
        operation,
        status: 0,
        reason: 0,
        detail: 0,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn restore_at_boot() {
    let _guard = setup();
    let dir = common::TempDir::new("startup");
    assert!(!table_exists(), "the namespace starts empty");

    let clock = Clock::new();
    let mut session = Session::start(&clock, dir.uid(), saved_minimal());
    session.run_to_steady();

    assert_eq!(session.client.phase(), Phase::Steady);
    assert_eq!(session.readies(), 1, "exactly one READY");
    assert_eq!(
        session.hio.table_at_ready,
        Some(true),
        "READY was sent after the commit created the table"
    );
    assert!(session.helper.ready_sent());
    assert!(session.helper.backend().ready());
    assert!(table_exists());
    let want = [answer(Phase::Restore, Operation::SyncCommit)];
    assert_eq!(session.answers, want);
    session.run_to_agent_connected();
}

#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn restart_with_the_table_present() {
    let _guard = setup();
    let dir = common::TempDir::new("restart");
    let clock = Clock::new();

    // The first run restores the saved ruleset into the empty namespace.
    let mut first = Session::start(&clock, dir.uid(), saved_minimal());
    first.run_to_steady();
    assert!(table_exists());
    drop(first);

    // A new helper and client over the same namespace: the table is there.
    let mut second = Session::start(&clock, dir.uid(), saved_minimal());
    assert_eq!(second.step(), Ok(()));
    assert_eq!(second.readies(), 1, "READY at the first step");
    second.run_to_steady();

    assert_eq!(second.readies(), 1, "exactly one READY");
    assert!(second.helper.backend().ready());
    let want = [answer(Phase::Reload, Operation::SyncCommit)];
    assert_eq!(second.answers, want);
    second.run_to_agent_connected();
}

#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN in a private network namespace"]
fn nothing_saved() {
    let _guard = setup();
    let dir = common::TempDir::new("nothing");
    assert!(!table_exists(), "the namespace starts empty");

    let clock = Clock::new();
    let mut session = Session::start(&clock, dir.uid(), Saved::Missing);
    session.run_to_steady();

    assert_eq!(session.client.phase(), Phase::Steady);
    assert_eq!(session.readies(), 1, "exactly one READY");
    assert!(session.helper.ready_sent());
    assert!(session.helper.backend().ready());
    let phase = Phase::StartupComplete(StartupReason::NoRuleset);
    let want = [answer(phase, Operation::StartupComplete)];
    assert_eq!(session.answers, want);

    // A changed text goes out at the earliest STATUS_INTERVAL (1 s) after the
    // last attempt, so the text after STARTUP_COMPLETE is seen only later.
    session.step_for(Duration::from_millis(1_500));
    assert_eq!(session.latest_status(), Some(ServiceStatus::Unprotected));
    for notice in &session.hio.notices {
        if let Notice::Status(status) = notice {
            assert_eq!(*status, ServiceStatus::Unprotected);
        }
    }
}
