//! The logic of the agent's programs that needs no operating system: the
//! parsers of the bootstrap inputs, the helper's configuration, the saved
//! ruleset, the notify target, the judgement of a service's privileges and the
//! exit codes (docs/linux-agent-security-spec.md §9, §10, §13, §20, §25;
//! ADR 0004 D2, D4, D8, D9; ADR 0005 D2, D6, D7, U13).
//!
//! It also holds the helper loop and the client (spec §16, §17, §19,
//! §21-§24, §41, §42, §53; ADR 0004 D5, D7), the Network Agent's loop, whose
//! life does not depend on the helper's (ADR 0005 D5), and the notices and
//! the status text for the service manager (spec §4; ADR 0005 D6). They
//! reach the clock, the channel and the notify socket only through
//! [`ChannelIo`] and [`HelperIo`]. The loop's decisions about the poll
//! timeout and the levels and text of its log lines are here too, so tests
//! reach them (ADR 0004 A46). So are two judgements of the Network Agent:
//! when its loop counts as hung ([`HangCheck`], ADR 0005 D6) and which failed
//! connects are logged ([`ConnectLog`], ADR 0005 D4).
//!
//! `surma-helper` runs [`HelperLoop`] and `surma-agent` runs [`AgentLoop`]; no
//! program runs both sides (ADR 0005 D1, D5). [`combined_step`], which does
//! (ADR 0004 D6), is used only by tests and goes in step 4b of ADR 0005.
//!
//! The crate performs no I/O, keeps no clock and logs nothing. Its errors are
//! fixed kinds and line numbers, never text from a file (spec §36).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod agent_loop;
mod client;
mod conf;
mod connect_log;
mod hang;
mod helper;
mod io;
mod keys;
mod notify;
mod privileges;
mod report;
mod saved;
mod status;

use alloc::vec::Vec;

use surma_ipc as ipc;
use surma_ipc::ruleset;
use surma_nft as nft;
use surma_nft::Millis;

pub use agent_loop::AgentLoop;
pub use client::{Answer, Client, Held, Lost, Phase};
pub use conf::{parse_agent_conf, parse_failsafe_conf, parse_helper_conf, parse_surma_conf};
pub use connect_log::{ConnectFailure, ConnectLog};
pub use hang::HangCheck;
pub use helper::{Disconnect, HelperBackend, HelperLoop};
pub use io::{ChannelIo, HelperIo, Received};
pub use keys::{parse_host_id, parse_key_file, parse_key_name};
pub use notify::{Notice, NotifyTarget, notify_target};
pub use privileges::Privileges;
pub use report::{NoticeLog, answer_priority, poll_timeout};
pub use saved::{Saved, SavedRuleset};
pub use status::{Peer, ServiceStatus, helper_status};

/// How often the client sends a request when it has nothing else to send
/// (spec §41; ADR 0004 A4).
pub const HEARTBEAT_INTERVAL: Millis = Millis(1_000);
/// How long the helper waits for a valid message, and the client for a
/// response, before the connection ends (spec §41; ADR 0004 A4; ADR 0005 D5).
pub const HEARTBEAT_TIMEOUT: Millis = Millis(5_000);
/// How often `WATCHDOG=1` is sent (ADR 0004 D8).
pub const WATCHDOG_INTERVAL: Millis = Millis(10_000);
/// How soon a `WATCHDOG=1` refused with `EAGAIN` is tried again (ADR 0005
/// D6).
pub const WATCHDOG_RETRY_INTERVAL: Millis = Millis(100);
/// The least time between two status texts, and between a failed one and the
/// next attempt (ADR 0005 D6).
pub const STATUS_INTERVAL: Millis = Millis(1_000);
/// The least time between two accepts (ADR 0005 D4, D5).
pub const ACCEPT_INTERVAL: Millis = Millis(100);
/// How long the helper waits after an accept that failed (ADR 0005 D4).
pub const ACCEPT_RETRY: Millis = Millis(1_000);
/// How long the Network Agent waits after a failed connect or a lost
/// connection before it connects again (ADR 0005 D4, D5).
pub const RECONNECT_INTERVAL: Millis = Millis(1_000);
/// How long the Network Agent waits before it connects again to a helper with
/// another protocol version (ADR 0005 D5).
pub const VERSION_RETRY_INTERVAL: Millis = Millis(60_000);
/// The longest time between two turns of the Network Agent's loop (ADR 0005
/// D6).
pub const BEAT_INTERVAL: Millis = Millis(10_000);
/// How many looks in a row, one per second, must find the Network Agent's
/// loop counter unchanged before the loop counts as hung (spec §4; ADR 0005
/// D6).
pub const HUNG_TICKS: u32 = 30;
/// How often a failed connect is logged again while the same failure lasts
/// (ADR 0005 D4).
pub const CONNECT_LOG_INTERVAL: Millis = Millis(60_000);
/// The largest `surma.conf`, `agent.conf`, `helper.conf` or `failsafe.conf`
/// (ADR 0004 D4; ADR 0005 D2).
pub const MAX_CONFIG_FILE: usize = 65_536;
/// The longest line of `surma.conf`, `agent.conf`, `helper.conf` or
/// `failsafe.conf`, without its LF (ADR 0004 D4; ADR 0005 D2).
pub const MAX_CONFIG_LINE: usize = 1_024;
/// The most entries in `/etc/surma/ruleset-keys/` (ADR 0004 D4).
pub const MAX_KEYS: usize = 16;
/// The largest `ruleset.bin`: the canonical encoding at `DEFAULT_LIMITS` and
/// the signature, 46 + 1024·35 + 16384·20 + 4096·122 + 64 (ADR 0004 D4).
pub const MAX_SAVED_RULESET: usize = 863_342;
/// How often a `READY=1` refused with `EAGAIN` is retried (ADR 0004 D8).
pub const READY_RETRY_INTERVAL: Millis = Millis(100);
/// How long a `READY=1` refused with `EAGAIN` is retried (ADR 0004 D8).
pub const READY_RETRY_LIMIT: Millis = Millis(5_000);
/// Known sections and keys of `surma.conf`, which holds only settings both
/// services use (ADR 0005 D2, U13).
pub const SURMA_CONF_KEYS: &[(&str, &[&str])] = &[(
    "controller",
    &["stream_port", "enrollment_port", "addresses"],
)];
/// Known sections and keys of `agent.conf`, which only the Network Agent
/// uses (ADR 0005 D2, U13).
pub const AGENT_CONF_KEYS: &[(&str, &[&str])] = &[
    ("controller", &["endpoint", "ca_cert"]),
    ("bootstrap", &["token_file"]),
    ("security", &["landlock_required"]),
    (
        "timers",
        &[
            "heartbeat_interval",
            "status_poll_interval",
            "failsafe_timeout",
            "reconnect_max_backoff",
        ],
    ),
    ("logging", &["level"]),
];
/// Known sections and keys of `helper.conf`, which only the Firewall Helper
/// uses (ADR 0005 D2, U13).
pub const HELPER_CONF_KEYS: &[(&str, &[&str])] = &[
    ("timers", &["boot_wait_limit"]),
    ("security", &["landlock_required"]),
];
/// `boot_wait_limit` when `helper.conf` does not set it (ADR 0005 D6, U13).
pub const BOOT_WAIT_DEFAULT: Millis = Millis(30_000);
/// The least `boot_wait_limit`, in seconds (ADR 0005 D6, U13).
pub const BOOT_WAIT_MIN_SECONDS: u32 = 10;
/// The greatest `boot_wait_limit`, in seconds (ADR 0005 D6, U13).
pub const BOOT_WAIT_MAX_SECONDS: u32 = 300;
/// The time between the boot wait limit and systemd's start timeout: the
/// unit's `TimeoutStartSec=` (45 s) less [`BOOT_WAIT_DEFAULT`] (ADR 0005 D6).
pub const START_MARGIN: Millis = Millis(15_000);
/// How soon an `EXTEND_TIMEOUT_USEC=` that failed is tried again (ADR 0005
/// D6).
pub const EXTEND_RETRY_INTERVAL: Millis = Millis(100);

/// The exit code of a fatal error (ADR 0004 D9). Code 0 is never used, and
/// code 1 is left to the Rust runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    /// Arguments were given.
    Usage = 2,
    /// Built for an operating system other than Linux.
    NotLinux = 3,
    /// The uid, `NOTIFY_SOCKET`, or the notify socket's connect; also a
    /// service's privileges, its PID namespace, or disabling core dumps
    /// (ADR 0005 D7).
    Environment = 10,
    /// The Helper: its inputs, except for the host ID, or `Host::new`. The
    /// Network Agent: `/etc/surma` or `surma.conf`; an unusable `agent.conf`
    /// does not end it (ADR 0005 D7).
    Configuration = 11,
    /// The netlink sockets, or `NftBackend::new` (the startup probe).
    KernelInit = 12,
    /// The Helper: its listening socket or the socket's file (ADR 0005 D4). The
    /// Network Agent: its watchdog thread cannot be started, or no session ID
    /// can be drawn, also at a later connection (ADR 0005 D6, D7).
    IpcSetup = 13,
    /// End of file on an IPC end. No program returns 20 to 23 any more, only
    /// [`combined_step`] does; they go in step 4b of ADR 0005 (D7).
    ChannelClosed = 20,
    /// A receive or send error on an IPC end. Goes in step 4b.
    ChannelFailed = 21,
    /// The helper's heartbeat timer expired. Goes in step 4b.
    HelperHeartbeat = 22,
    /// A client check failed, or a response timed out. Goes in step 4b.
    ClientResponse = 23,
    /// The Helper's listening socket is unusable (ADR 0005 D4).
    ListenerFailed = 24,
    /// A broken invariant in the backend (spec §35).
    BackendFatal = 30,
    /// `READY=1` could not be sent.
    ReadyFailed = 31,
    /// A poll error other than `EINTR`, or `POLLNVAL`.
    PollInvariant = 32,
}

impl Exit {
    /// The process exit code.
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Why `surma.conf`, `agent.conf`, `helper.conf` or `failsafe.conf` was
/// rejected (ADR 0004 D4; ADR 0005 D2). The first error in file order is
/// returned; `MissingSection` and `MissingKey` only if no line has an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError {
    /// The line, counted from 1; 0 for the whole file.
    pub line: u32,
    pub kind: ParseErrorKind,
}

/// The kinds of [`ParseError`] (ADR 0004 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// The file is over [`MAX_CONFIG_FILE`] bytes (line 0).
    TooLarge,
    /// The line is over [`MAX_CONFIG_LINE`] bytes, without its LF.
    LineTooLong,
    /// A byte other than TAB, 0x20-0x7E and LF.
    BadByte,
    /// Neither a comment, a section nor a pair.
    Syntax,
    /// A pair before any section.
    OutsideSection,
    DuplicateSection,
    DuplicateKey,
    UnknownSection,
    UnknownKey,
    /// A required section is missing (line 0).
    MissingSection,
    /// A required key is missing (line 0).
    MissingKey,
    BadAddress,
    TooManyAddresses,
    BadPort,
    BadPrefix,
    TooManyPrefixes,
    /// Not a decimal number from [`BOOT_WAIT_MIN_SECONDS`] to
    /// [`BOOT_WAIT_MAX_SECONDS`] (ADR 0005 D6, U13).
    BadBootWaitLimit,
}

/// The `[controller]` keys of `surma.conf` (ADR 0004 D4; ADR 0005 D2, U13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerConfig {
    /// In file order.
    pub addresses: Vec<nft::Address>,
    pub stream_port: u16,
    pub enrollment_port: u16,
}

/// The settings of `helper.conf` (spec §9; ADR 0005 D2, D6, U13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelperConfig {
    /// How long the helper may hold back the network at boot while no ruleset
    /// is restored.
    pub boot_wait_limit: Millis,
}

impl Default for HelperConfig {
    /// The settings when `helper.conf` is missing or sets nothing.
    fn default() -> HelperConfig {
        HelperConfig {
            boot_wait_limit: BOOT_WAIT_DEFAULT,
        }
    }
}

/// The settings of `agent.conf` (ADR 0005 D2, U13). There is no `Default`,
/// because the file is required. No field yet: #31, #37 and #41 add them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentConfig {}

/// Everything the helper reads at bootstrap (spec §9; ADR 0004 D4; ADR 0005
/// D2, U13).
#[derive(Clone, Debug)]
pub struct HelperInputs {
    pub controller: ControllerConfig,
    /// `None`: no helper.conf; the defaults apply.
    pub helper: Option<HelperConfig>,
    /// `None`: no `failsafe.conf`.
    pub failsafe: Option<Vec<ruleset::Prefix>>,
    /// Sorted by ID, 1 to [`MAX_KEYS`] of them.
    pub keys: Vec<(u8, ruleset::PublicKey)>,
    /// `None`: no usable `host-id`.
    pub host_id: Option<[u8; 16]>,
}

/// Builds both configurations from one reading (§9): Host::new, then
/// ipc::Config { host_id: host_id or all zero, keys, limits,
/// failsafe_configured: host.has_failsafe() }.
///
/// `inputs.helper` is not used here: the program takes `boot_wait_limit` from
/// it before this call (ADR 0005 D6, U13).
pub fn helper_config(
    inputs: HelperInputs,
    agent_uid: u32,
    limits: ruleset::Limits,
) -> Result<(nft::Host, ipc::Config), nft::ConfigError> {
    let host = nft::Host::new(nft::HostConfig {
        controller_addresses: inputs.controller.addresses,
        stream_port: inputs.controller.stream_port,
        enrollment_port: inputs.controller.enrollment_port,
        agent_uid,
        failsafe_ssh_from: inputs.failsafe,
    })?;
    let config = ipc::Config {
        host_id: inputs.host_id.unwrap_or([0; 16]),
        keys: inputs.keys,
        limits,
        failsafe_configured: host.has_failsafe(),
    };
    Ok((host, config))
}

/// One iteration's calls of the combined loop, in this order: the helper's
/// pass, the client's turn, the helper's message and the client's turn
/// again. The first error, or end of the connection, ends the step (ADR 0004
/// D6; spec §53).
///
/// The two ends are connected from the start, so a helper that is not yet
/// connected is told so first; its heartbeat timer starts then (spec §41).
/// Used only by tests, until step 4b of ADR 0005 removes it: in the programs
/// the end of the connection ends neither process (ADR 0005 D5).
pub fn combined_step<B: HelperBackend>(
    helper: &mut HelperLoop<B>,
    client: &mut Client,
    helper_io: &mut dyn HelperIo,
    client_io: &mut dyn ChannelIo,
    events_ready: bool,
) -> Result<(), Exit> {
    if !helper.is_connected() {
        helper.accepted(helper_io.now());
    }
    helper.pass(helper_io, events_ready)?;
    client.turn(client_io).map_err(lost_exit)?;
    if let Some(end) = helper.message(helper_io)? {
        return Err(disconnect_exit(end));
    }
    client.turn(client_io).map_err(lost_exit)
}

/// The exit for a connection that ended at the helper (ADR 0004 D9).
fn disconnect_exit(end: Disconnect) -> Exit {
    match end {
        Disconnect::Closed => Exit::ChannelClosed,
        Disconnect::RecvFailed(_) | Disconnect::SendFailed(_) => Exit::ChannelFailed,
        Disconnect::Silent => Exit::HelperHeartbeat,
    }
}

/// The exit for a connection that ended at the client (ADR 0004 D9).
fn lost_exit(lost: Lost) -> Exit {
    match lost {
        Lost::Closed => Exit::ChannelClosed,
        Lost::RecvFailed(_) | Lost::SendFailed(_) => Exit::ChannelFailed,
        Lost::NoAnswer | Lost::BadResponse | Lost::Version => Exit::ClientResponse,
    }
}

/// `at` plus `delay`, saturating.
pub(crate) const fn after(at: Millis, delay: Millis) -> Millis {
    Millis(at.0.saturating_add(delay.0))
}
