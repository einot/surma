//! The Firewall Helper's sockets, backend and loop (ADR 0005 D4, D5, D6, D7
//! steps 6 and 8; ADR 0004 D5, D8, D10; docs/linux-agent-security-spec.md
//! §16, §41, §53).

use rustix::event::{PollFd, PollFlags};
use surma_agent_core as agent;
use surma_agent_core::{Disconnect, Exit, HelperInputs, Notice, NotifyTarget};
use surma_agent_io::{Channel, Clock, log, wait};
use surma_ipc as ipc;
use surma_ipc::MAX_IPC_MESSAGE;
use surma_ipc::ruleset::DEFAULT_LIMITS;
use surma_nft as nft;
use surma_nft::Millis;
use surma_nlsock::NetlinkSocket;

use crate::{Accepted, Listener, Notifier};

type Kernel = nft::NetlinkKernel<NetlinkSocket, NetlinkSocket>;
type Backend = nft::NftBackend<Kernel>;

/// What the listening socket is polled for. `RDHUP` shows that its receiving
/// side was shut down.
const LISTENER_EVENTS: PollFlags = PollFlags::IN.union(PollFlags::RDHUP);

/// The errnos after which an accept is tried again (ADR 0005 D4).
const ENOMEM: u16 = 12;
const ENFILE: u16 = 23;
const EMFILE: u16 = 24;
const ENOBUFS: u16 = 105;

/// The error of a receive or send without a connection.
const ENOTCONN: u16 = 107;

/// Opens the notify and netlink sockets, probes the kernel and runs the loop,
/// starting without a connection (ADR 0005 D7 steps 6 and 8). Returns only
/// when the process must end.
///
/// The caller has made all checks and read the inputs. `agent_uid` is the
/// owner of the socket file (ADR 0005 D4). `clock` was created at the start of
/// the process, so the process started at `Millis(0)`.
pub fn serve(
    listener: Listener,
    agent_uid: u32,
    inputs: HelperInputs,
    notify: &NotifyTarget,
    clock: Clock,
) -> Exit {
    // For the loop; `helper_config` consumes the inputs (ADR 0005 D6).
    let host_id = inputs.host_id.is_some();
    let boot_wait_limit = inputs.helper.unwrap_or_default().boot_wait_limit;
    let (host, config) = match agent::helper_config(inputs, agent_uid, DEFAULT_LIMITS) {
        Ok(pair) => pair,
        Err(error) => {
            log::refusal("config_refused", &error);
            return Exit::Configuration;
        }
    };

    let notifier = match Notifier::connect(notify) {
        Ok(notifier) => notifier,
        Err(errno) => {
            log::failure("notify_connect_failed", errno);
            return Exit::Environment;
        }
    };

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

    let machine = ipc::Machine::new(config);
    let helper = agent::HelperLoop::new(machine, backend, host_id, Millis(0), boot_wait_limit);
    let io = HelperSide {
        channel: None,
        notifier,
        clock,
        notices: agent::NoticeLog::new(),
    };
    helper_loop(&listener, agent_uid, helper, io)
}

/// Polls, accepts at most one connection, then makes one turn (spec §53;
/// ADR 0005 D4, D5). After every turn, also one that failed, it logs that the
/// boot wait limit was reached (ADR 0005 D6). Returns the first `Err`.
fn helper_loop(
    listener: &Listener,
    agent_uid: u32,
    mut helper: agent::HelperLoop<Backend>,
    mut io: HelperSide,
) -> Exit {
    loop {
        let now = io.clock.now();
        let timeout = agent::poll_timeout(helper.wake_at(now), None, now);
        // Polled at any other time, a waiting connection would end every poll
        // at once (ADR 0005 D4).
        let listening = helper.may_accept(now);
        let ipc_fd = match &io.channel {
            Some(channel) => Some(PollFd::new(channel, PollFlags::IN)),
            None if listening => Some(PollFd::new(listener, LISTENER_EVENTS)),
            None => None,
        };
        let event_fd = PollFd::new(helper.backend().kernel().event_socket(), PollFlags::IN);
        let ready = match wait_for(event_fd, ipc_fd, timeout) {
            Ok(Some(ready)) => ready,
            // Interrupted.
            Ok(None) => continue,
            Err(exit) => return exit,
        };

        if listening && !ready.ipc.is_empty() {
            let accepted = accept(listener, agent_uid, ready.ipc, &mut helper, &mut io);
            if let Err(exit) = accepted {
                return exit;
            }
        }

        let result = helper.turn(&mut io, !ready.events.is_empty());
        if let Some(protected) = helper.take_limit_reached() {
            let protected = u8::from(protected);
            log::line(
                log::ERROR,
                format_args!("boot_wait_limit_reached protected={protected}"),
            );
        }
        match result {
            Ok(None) => {}
            Ok(Some(reason)) => {
                // Closes the descriptor (ADR 0005 D5).
                io.channel = None;
                connection_ended(reason);
            }
            Err(exit) => {
                let fatal = helper.backend().fatal();
                if let (Exit::BackendFatal, Some(fatal)) = (exit, fatal) {
                    log_fatal(fatal);
                }
                return exit;
            }
        }
    }
}

/// The events one poll gave.
struct Ready {
    /// Of the nftables event socket.
    events: PollFlags,
    /// Of the connection or the listening socket; empty if neither was
    /// polled.
    ipc: PollFlags,
}

/// One poll of the event socket and, if there is one, the second descriptor.
/// `None`: interrupted.
fn wait_for(
    events: PollFd<'_>,
    ipc: Option<PollFd<'_>>,
    timeout: Millis,
) -> Result<Option<Ready>, Exit> {
    let Some(ipc) = ipc else {
        let mut fds = [events];
        if !wait(&mut fds, timeout)? {
            return Ok(None);
        }
        let [events] = &fds;
        return Ok(Some(Ready {
            events: events.revents(),
            ipc: PollFlags::empty(),
        }));
    };
    let mut fds = [events, ipc];
    if !wait(&mut fds, timeout)? {
        return Ok(None);
    }
    let [events, ipc] = &fds;
    Ok(Some(Ready {
        events: events.revents(),
        ipc: ipc.revents(),
    }))
}

/// One accept and what follows from it (ADR 0005 D4). `events` is what the
/// poll gave for the listening socket. The clock is read after the accept, so
/// that the pause and the heartbeat timer start there. `Err`: the listening
/// socket is unusable.
fn accept(
    listener: &Listener,
    agent_uid: u32,
    events: PollFlags,
    helper: &mut agent::HelperLoop<Backend>,
    io: &mut HelperSide,
) -> Result<(), Exit> {
    match listener.accept(agent_uid) {
        Ok(Accepted::Peer(channel)) => {
            io.channel = Some(channel);
            helper.accepted(io.clock.now());
            log::line(log::NOTICE, format_args!("connected"));
        }
        Ok(Accepted::WrongUid { uid }) => {
            log::line(log::WARNING, format_args!("connection_refused uid={uid}"));
            helper.refused(io.clock.now());
        }
        Ok(Accepted::HungUp) => helper.refused(io.clock.now()),
        Ok(Accepted::Nothing) => {
            // A listening socket that was shut down never gives a connection
            // again. If only its receiving side was, a non-blocking accept
            // gives EAGAIN in Linux 5.15, not an error of its own.
            if events.intersects(PollFlags::HUP | PollFlags::RDHUP | PollFlags::ERR) {
                log::failure("listener_failed", 0);
                return Err(Exit::ListenerFailed);
            }
            helper.refused(io.clock.now());
        }
        Err(errno @ (ENFILE | EMFILE | ENOBUFS | ENOMEM)) => {
            log::line(log::WARNING, format_args!("accept_failed errno={errno}"));
            helper.accept_failed(io.clock.now());
        }
        Err(errno) => {
            log::failure("listener_failed", errno);
            return Err(Exit::ListenerFailed);
        }
    }
    Ok(())
}

/// The `connection_ended` line; the errno is 0 where there is none (ADR 0005
/// D7, Log lines).
fn connection_ended(reason: Disconnect) {
    let (name, errno) = match reason {
        Disconnect::Closed => ("closed", 0),
        Disconnect::RecvFailed(errno) => ("recv", errno),
        Disconnect::SendFailed(errno) => ("send", errno),
        Disconnect::Silent => ("silent", 0),
    };
    log::line(
        log::WARNING,
        format_args!("connection_ended reason={name} errno={errno}"),
    );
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

/// A failed receive or send on the connection, before the error is returned;
/// `EAGAIN` on a receive is `Received::Nothing` and never reaches here
/// (ADR 0004 D10, A47; ADR 0005 D7).
fn channel_failed(call: &str, errno: u16) {
    log::line(
        log::ERROR,
        format_args!("channel_failed side=helper call={call} errno={errno}"),
    );
}

/// The helper's I/O: the connection, the notify socket and the clock
/// (ADR 0004 D5, D8; ADR 0005 D5).
struct HelperSide {
    /// `None` while listening. The loop then neither receives nor sends.
    channel: Option<Channel>,
    notifier: Option<Notifier>,
    clock: Clock,
    /// Which failed notices are logged (ADR 0004 D10, A46; ADR 0005 D6).
    notices: agent::NoticeLog,
}

impl agent::ChannelIo for HelperSide {
    fn now(&mut self) -> Millis {
        self.clock.now()
    }

    fn recv(&mut self, buf: &mut [u8; MAX_IPC_MESSAGE]) -> Result<agent::Received, u16> {
        let Some(channel) = self.channel.as_mut() else {
            return Err(ENOTCONN);
        };
        let result = channel.recv(buf);
        if let Err(errno) = result {
            channel_failed("recv", errno);
        }
        result
    }

    fn send(&mut self, message: &[u8]) -> Result<(), u16> {
        let Some(channel) = self.channel.as_mut() else {
            return Err(ENOTCONN);
        };
        let result = channel.send(message);
        if let Err(errno) = result {
            channel_failed("send", errno);
        }
        result
    }
}

impl agent::HelperIo for HelperSide {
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

impl HelperSide {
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
