//! `run()` on Linux: the start order and the combined loop (ADR 0004 D3, D4
//! Reasons, D6, D7 Answers, D8, D9, D10, A45, A46, A47; ADR 0005 D2, D5, D6,
//! D7, U13; docs/linux-agent-security-spec.md §4, §9, §37, §41, §44, §53,
//! §54).

use std::os::unix::ffi::OsStrExt;

use rustix::event::{Nsecs, PollFd, PollFlags, Secs, Timespec, poll};
use rustix::io::Errno;
use surma_agent_core as agent;
use surma_agent_core::{Exit, Notice};
use surma_agent_io::{errno, log};
use surma_ipc as ipc;
use surma_ipc::MAX_IPC_MESSAGE;
use surma_ipc::ruleset::DEFAULT_LIMITS;
use surma_nft as nft;
use surma_nft::Millis;
use surma_nlsock::NetlinkSocket;

use crate::{Channel, Clock, Notifier};

type Kernel = nft::NetlinkKernel<NetlinkSocket, NetlinkSocket>;
type Backend = nft::NftBackend<Kernel>;

/// D3 in order; returns the exit that ended the process.
pub(crate) fn start() -> Exit {
    // Before everything else: the boot wait limit counts from the start of
    // the process (ADR 0005 D6).
    let clock = Clock::new();
    let started = clock.now();

    // Step 1.
    if std::env::args_os().nth(1).is_some() {
        return Exit::Usage;
    }

    // Step 2.
    let uid = rustix::process::getuid();
    let euid = rustix::process::geteuid();
    if uid.is_root() || uid.as_raw() != euid.as_raw() {
        log::line(log::ERROR, format_args!("bad_uid"));
        return Exit::Environment;
    }
    let agent_uid = uid.as_raw();

    // Step 3: NOTIFY_SOCKET is the only variable read (spec §37).
    let value = std::env::var_os("NOTIFY_SOCKET");
    let target = match agent::notify_target(value.as_deref().map(OsStrExt::as_bytes)) {
        Some(target) => target,
        None => {
            log::line(log::ERROR, format_args!("notify_socket_invalid"));
            return Exit::Environment;
        }
    };
    if target == agent::NotifyTarget::None {
        log::line(log::NOTICE, format_args!("notify_socket_unset"));
    }

    // Step 4: the helper's inputs, then agent.conf (ADR 0005 D2, D7, U13).
    let paths = crate::Paths::production();
    let owners = crate::Owners {
        config_uid: 0,
        state_uid: agent_uid,
    };
    let (inputs, host_id_reason) = match crate::read_helper_inputs(&paths, &owners) {
        Ok(pair) => pair,
        Err(error) => {
            log::input_error(&error);
            return Exit::Configuration;
        }
    };
    if inputs.helper.is_none() {
        log::config_defaults(crate::InputFile::HelperConf);
    }
    if let Some(reason) = host_id_reason {
        // Every ruleset is rejected until host-id is repaired (ADR 0004 D4,
        // D4 Reasons, A45).
        log::unusable(log::WARNING, "host_id_unusable", &reason);
    }
    // AgentConfig has no field yet, so only the error matters.
    if let Err(error) = crate::read_agent_conf(&paths, &owners) {
        log::input_error(&error);
        return Exit::Configuration;
    }
    // For the helper loop; `helper_config` consumes the inputs (ADR 0005 D6).
    let host_id = inputs.host_id.is_some();
    let boot_wait_limit = inputs.helper.unwrap_or_default().boot_wait_limit;
    let (host, config) = match agent::helper_config(inputs, agent_uid, DEFAULT_LIMITS) {
        Ok(pair) => pair,
        Err(error) => {
            log::refusal("config_refused", &error);
            return Exit::Configuration;
        }
    };

    // Step 5.
    let (helper_end, client_end) = match crate::channel_pair() {
        Ok(pair) => pair,
        Err(errno) => {
            log::failure("socketpair_failed", errno);
            return Exit::IpcSetup;
        }
    };

    // Step 6.1.
    let notifier = match Notifier::connect(&target) {
        Ok(notifier) => notifier,
        Err(errno) => {
            log::failure("notify_connect_failed", errno);
            return Exit::Environment;
        }
    };

    // Step 6.2.
    let max_len = nft::max_batch_len(DEFAULT_LIMITS, &host);
    let command = match NetlinkSocket::command(max_len) {
        Ok(socket) => socket,
        Err(errno) => {
            log::failure("command_socket_failed", errno);
            return Exit::KernelInit;
        }
    };
    let events = match NetlinkSocket::events() {
        Ok(socket) => socket,
        Err(errno) => {
            log::failure("event_socket_failed", errno);
            return Exit::KernelInit;
        }
    };
    let kernel = nft::NetlinkKernel::new(command, events, DEFAULT_LIMITS, &host);
    let backend = match nft::NftBackend::new(host, DEFAULT_LIMITS, kernel) {
        Ok(backend) => backend,
        Err(error) => {
            log::refusal("kernel_init_failed", &error);
            return Exit::KernelInit;
        }
    };

    // Step 6.3.
    let machine = ipc::Machine::new(config);

    // Step 7.
    // Logged as soon as the file is read, whatever the table's state (spec
    // §44; ADR 0004 D4 Reasons, A45).
    let (saved, saved_reason) = crate::read_saved_ruleset(&paths, &owners);
    match (&saved, &saved_reason) {
        (agent::Saved::Missing, _) => {
            log::line(log::NOTICE, format_args!("saved_ruleset_missing"));
        }
        (agent::Saved::Invalid, Some(reason)) => {
            log::unusable(log::WARNING, "saved_ruleset_unusable", reason);
        }
        _ => {}
    }
    let session_id = match crate::session_id() {
        Ok(id) => id,
        Err(errno) => {
            log::failure("session_id_failed", errno);
            return Exit::IpcSetup;
        }
    };
    let client = match agent::Client::new(session_id, saved, clock.now()) {
        Some(client) => client,
        // `session_id` is never all zero.
        None => return Exit::IpcSetup,
    };

    // Step 8: the helper's heartbeat timer starts in the first
    // `combined_step`, which connects the helper (spec §41; ADR 0005 D5).
    let helper = agent::HelperLoop::new(machine, backend, host_id, started, boot_wait_limit);
    let helper_io = HelperSide {
        channel: helper_end,
        notifier,
        clock: &clock,
        notices: agent::NoticeLog::new(),
    };
    let client_io = ClientSide {
        channel: client_end,
        clock: &clock,
    };
    combined_loop(helper, client, helper_io, client_io)
}

/// D6: poll the three descriptors, then `combined_step`, then log the
/// client's answers (D7 Answers), then that the boot wait limit was reached
/// (ADR 0005 D6), then a fatal backend's kind (A47). Returns the first `Err`.
fn combined_loop(
    mut helper: agent::HelperLoop<Backend>,
    mut client: agent::Client,
    mut helper_io: HelperSide<'_>,
    mut client_io: ClientSide<'_>,
) -> Exit {
    loop {
        let now = helper_io.clock.now();
        let millis = agent::poll_timeout(helper.wake_at(now), client.wake_at(), now);
        let timeout = timespec(millis);
        let events_ready = {
            let events = helper.backend().kernel().event_socket();
            let mut fds = [
                PollFd::new(&helper_io.channel, PollFlags::IN),
                PollFd::new(events, PollFlags::IN),
                PollFd::new(&client_io.channel, PollFlags::IN),
            ];
            match poll(&mut fds, Some(&timeout)) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(error) => {
                    log::failure("poll_failed", errno(error));
                    return Exit::PollInvariant;
                }
            }
            if fds.iter().any(|fd| fd.revents().contains(PollFlags::NVAL)) {
                log::line(log::ERROR, format_args!("poll_invalid_descriptor"));
                return Exit::PollInvariant;
            }
            fds.get(1).is_some_and(|fd| !fd.revents().is_empty())
        };
        let result = agent::combined_step(
            &mut helper,
            &mut client,
            &mut helper_io,
            &mut client_io,
            events_ready,
        );
        // One line per answer (ADR 0004 D7 Answers, D10, A46).
        while let Some(answer) = client.take_answer() {
            let priority = agent::answer_priority(&answer);
            log::line(priority, format_args!("answer {answer}"));
        }
        // Also after a step that failed (ADR 0005 D6, D7).
        if let Some(protected) = helper.take_limit_reached() {
            let protected = u8::from(protected);
            log::line(
                log::ERROR,
                format_args!("boot_wait_limit_reached protected={protected}"),
            );
        }
        if let Err(exit) = result {
            let fatal = helper.backend().fatal();
            if let (Exit::BackendFatal, Some(fatal)) = (exit, fatal) {
                log_fatal(fatal);
            }
            return exit;
        }
    }
}

/// [`agent::poll_timeout`]'s milliseconds as the poll timeout (ADR 0004 D6).
fn timespec(timeout: Millis) -> Timespec {
    let millis = timeout.0;
    let secs = millis.checked_div(1_000).unwrap_or(0);
    let rest = millis.checked_rem(1_000).unwrap_or(0);
    let nanos = rest.saturating_mul(1_000_000);
    Timespec {
        tv_sec: Secs::try_from(secs).unwrap_or(Secs::MAX),
        tv_nsec: Nsecs::try_from(nanos).unwrap_or(0),
    }
}

/// The backend's fatal kind, before the exit line; `Query` and `EventsLost`
/// give their errno, the other kinds 0 (ADR 0004 D10, A47).
fn log_fatal(fatal: nft::Fatal) {
    let (kind, errno) = match fatal {
        nft::Fatal::Ambiguous => ("ambiguous", 0),
        nft::Fatal::Query { errno } => ("query", errno),
        nft::Fatal::TargetMismatch => ("target_mismatch", 0),
        nft::Fatal::EventsLost { errno } => ("events_lost", errno),
    };
    log::line(
        log::ERROR,
        format_args!("backend_fatal kind={kind} errno={errno}"),
    );
}

/// A failed receive or send on an IPC end, before the error is returned;
/// `EAGAIN` on a receive is `Received::Nothing` and never reaches here
/// (ADR 0004 D10, A47).
fn channel_failed(side: &str, call: &str, errno: u16) {
    log::line(
        log::ERROR,
        format_args!("channel_failed side={side} call={call} errno={errno}"),
    );
}

/// The helper's I/O: its end of the socketpair, the notify socket and the
/// clock (ADR 0004 D5, D8).
struct HelperSide<'c> {
    channel: Channel,
    notifier: Option<Notifier>,
    clock: &'c Clock,
    /// Which failed notices are logged (ADR 0004 D10, A46; ADR 0005 D6).
    notices: agent::NoticeLog,
}

impl agent::ChannelIo for HelperSide<'_> {
    fn now(&mut self) -> Millis {
        self.clock.now()
    }

    fn recv(&mut self, buf: &mut [u8; MAX_IPC_MESSAGE]) -> Result<agent::Received, u16> {
        let result = self.channel.recv(buf);
        if let Err(errno) = result {
            channel_failed("helper", "recv", errno);
        }
        result
    }

    fn send(&mut self, message: &[u8]) -> Result<(), u16> {
        let result = self.channel.send(message);
        if let Err(errno) = result {
            channel_failed("helper", "send", errno);
        }
        result
    }
}

impl agent::HelperIo for HelperSide<'_> {
    /// Sends the notice, logging a failure before returning it. After a
    /// success the next failure of that kind is logged again (ADR 0005 D6).
    /// With no notify socket nothing is sent and nothing fails (ADR 0004 D8,
    /// D10).
    fn notify(&mut self, notice: Notice) -> Result<(), u16> {
        let result = match self.notifier.as_mut() {
            Some(notifier) => notifier.send(notice),
            None => return Ok(()),
        };
        match result {
            Ok(()) => self.notices.sent(notice),
            Err(errno) => self.log_failure(notice, errno),
        }
        result
    }
}

impl HelperSide<'_> {
    /// The `notify_failed` line at the level [`agent::NoticeLog::priority`]
    /// gives, or no line. It names the kind only, not the value or the text
    /// (ADR 0004 D10, A46; ADR 0005 D7).
    fn log_failure(&mut self, notice: Notice, errno: u16) {
        let name = match notice {
            Notice::Ready => "READY",
            Notice::ExtendStart(_) => "EXTEND_TIMEOUT",
            Notice::Watchdog => "WATCHDOG",
            Notice::Status(_) => "STATUS",
        };
        if let Some(priority) = self.notices.priority(notice, errno) {
            log::line(
                priority,
                format_args!("notify_failed notice={name} errno={errno}"),
            );
        }
    }
}

/// The client's I/O: its end of the socketpair and the clock (ADR 0004 D7).
struct ClientSide<'c> {
    channel: Channel,
    clock: &'c Clock,
}

impl agent::ChannelIo for ClientSide<'_> {
    fn now(&mut self) -> Millis {
        self.clock.now()
    }

    fn recv(&mut self, buf: &mut [u8; MAX_IPC_MESSAGE]) -> Result<agent::Received, u16> {
        let result = self.channel.recv(buf);
        if let Err(errno) = result {
            channel_failed("client", "recv", errno);
        }
        result
    }

    fn send(&mut self, message: &[u8]) -> Result<(), u16> {
        let result = self.channel.send(message);
        if let Err(errno) = result {
            channel_failed("client", "send", errno);
        }
        result
    }
}
