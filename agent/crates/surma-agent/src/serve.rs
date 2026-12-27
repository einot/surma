//! The Network Agent's loop: connect to the Firewall Helper, offer it the
//! saved ruleset, keep the connection, and connect again when it has ended
//! (ADR 0005 D4 Connecting, D5, D6, D7 step 5 and Log lines; ADR 0004 D7, D10;
//! docs/linux-agent-security-spec.md §16, §41, §42).

use std::mem::{Discriminant, discriminant};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use rustix::event::{PollFd, PollFlags};
use surma_agent_core as agent;
use surma_agent_core::{AgentLoop, Client, ConnectFailure, ConnectLog, Exit, Lost, Saved};
use surma_agent_io::{
    Channel, Clock, InputError, InputErrorKind, InputFile, Owners, Paths, log, wait,
};
use surma_ipc::MAX_IPC_MESSAGE;
use surma_nft::Millis;

use crate::{ConnectError, connect_helper, read_saved_ruleset, session_id};

/// The error of a receive or send without a connection.
const ENOTCONN: u16 = 107;

/// Runs the loop, starting without a connection. No failure of the helper, of
/// the connection or of the saved ruleset ends it. Returns only when the
/// process must end: `PollInvariant`, or `IpcSetup` if no session ID can be
/// drawn (ADR 0005 D5, D7 step 5).
///
/// The caller has made all checks. `socket` is where the helper's socket is,
/// and `listener_uid` the UID that must have made it listen, 0 in production
/// (ADR 0005 D4). `owners.state_uid` is the process's own UID. `beat` is
/// counted up at every turn, for the watchdog (ADR 0005 D6).
pub fn serve(
    socket: &Path,
    listener_uid: u32,
    paths: &Paths,
    owners: &Owners,
    beat: &AtomicU32,
    clock: Clock,
) -> Exit {
    let mut agent = AgentLoop::new(clock.now());
    let mut io = AgentSide {
        channel: None,
        clock,
    };
    let mut connector = Connector {
        socket,
        listener_uid,
        paths,
        owners,
        connect_log: ConnectLog::new(),
        saved_reason: None,
    };
    loop {
        // Before anything that can block, and also after an interrupted poll.
        // It wraps around (ADR 0005 D6).
        beat.fetch_add(1, Ordering::Relaxed);

        if agent.may_connect(io.clock.now()) {
            let attempt = connector.attempt(&mut agent, &mut io);
            if let Err(exit) = attempt {
                return exit;
            }
        }

        let now = io.clock.now();
        let timeout = agent::poll_timeout(agent.wake_at(now), now);
        match wait_for(io.channel.as_ref(), timeout) {
            Ok(true) => {}
            // Interrupted.
            Ok(false) => continue,
            Err(exit) => return exit,
        }

        let lost = agent.turn(&mut io);
        // Also after a turn that ended the connection (ADR 0005 D7).
        while let Some(answer) = agent.take_answer() {
            let priority = agent::answer_priority(&answer);
            log::line(priority, format_args!("answer {answer}"));
        }
        if let Some(lost) = lost {
            // Closes the descriptor (ADR 0005 D5).
            io.channel = None;
            connection_ended(lost);
        }
    }
}

/// One poll of the connection, or of nothing if there is none. `Ok(false)`:
/// interrupted.
fn wait_for(channel: Option<&Channel>, timeout: Millis) -> Result<bool, Exit> {
    match channel {
        Some(channel) => wait(&mut [PollFd::new(channel, PollFlags::IN)], timeout),
        None => wait(&mut [], timeout),
    }
}

/// What an attempt to connect needs, and what was logged about earlier ones.
struct Connector<'a> {
    socket: &'a Path,
    listener_uid: u32,
    paths: &'a Paths,
    owners: &'a Owners,
    /// Which failed connects are logged (ADR 0005 D4).
    connect_log: ConnectLog,
    /// Why the saved ruleset could not be used at the last read; `None` if it
    /// could, or before the first read (ADR 0005 D7).
    saved_reason: Option<InputError>,
}

impl Connector<'_> {
    /// One attempt. The saved ruleset is read from disk before every one and
    /// never kept for a later connection: a restarted helper could otherwise
    /// be given an old policy (ADR 0005 D5). `Err`: no session ID.
    fn attempt(&mut self, agent: &mut AgentLoop, io: &mut AgentSide) -> Result<(), Exit> {
        let (saved, reason) = read_saved_ruleset(self.paths, self.owners);
        self.log_saved(&saved, reason);
        let session = match session_id() {
            Ok(session) => session,
            Err(errno) => {
                log::failure("session_id_failed", errno);
                return Err(Exit::IpcSetup);
            }
        };
        match connect_helper(self.socket, self.listener_uid) {
            Ok(channel) => {
                let client = Client::new(session, saved, io.clock.now());
                // `session_id` never gives an ID that is all zero.
                let client = client.ok_or(Exit::IpcSetup)?;
                io.channel = Some(channel);
                agent.connected(client);
                self.connect_log.connected();
                log::line(log::NOTICE, format_args!("connected"));
            }
            Err(error) => {
                let now = io.clock.now();
                agent.connect_failed(now);
                self.log_failed(error, now);
            }
        }
        Ok(())
    }

    /// The line about an unusable saved ruleset, only if the outcome differs
    /// from that of the read before: while the helper is stopped, the file is
    /// read once per second (ADR 0005 D7).
    fn log_saved(&mut self, saved: &Saved, reason: Option<InputError>) {
        if reason.map(outcome) == self.saved_reason.map(outcome) {
            return;
        }
        self.saved_reason = reason;
        match (saved, reason) {
            (_, None) => {}
            (Saved::Missing, Some(_)) => {
                log::line(log::NOTICE, format_args!("saved_ruleset_missing"));
            }
            (_, Some(error)) => log::unusable(log::WARNING, "saved_ruleset_unusable", &error),
        }
    }

    /// The line about a failed connect, if [`ConnectLog`] gives a level
    /// (ADR 0005 D4, D7).
    fn log_failed(&mut self, error: ConnectError, now: Millis) {
        match error {
            ConnectError::Io { errno } => {
                let failure = ConnectFailure::Io(errno);
                if let Some(priority) = self.connect_log.failed(failure, now) {
                    log::line(priority, format_args!("connect_failed errno={errno}"));
                }
            }
            ConnectError::WrongPeer { uid } => {
                let failure = ConnectFailure::WrongPeer(uid);
                if let Some(priority) = self.connect_log.failed(failure, now) {
                    log::line(priority, format_args!("wrong_listener uid={uid}"));
                }
            }
        }
    }
}

/// What counts as the outcome of a failed read: the file, the kind and the
/// errno, 0 where there is none. The owner, group and mode found do not count
/// (ADR 0005 D7).
fn outcome(error: InputError) -> (InputFile, Discriminant<InputErrorKind>, u16) {
    let errno = match error.kind {
        InputErrorKind::Io { errno } => errno,
        _ => 0,
    };
    (error.file, discriminant(&error.kind), errno)
}

/// The `connection_ended` line, whose errno is 0 where there is none, or
/// `helper_version_mismatch` in its place (ADR 0005 D5, D7 Log lines).
fn connection_ended(lost: Lost) {
    let (name, errno) = match lost {
        Lost::Closed => ("closed", 0),
        Lost::RecvFailed(errno) => ("recv", errno),
        Lost::SendFailed(errno) => ("send", errno),
        Lost::NoAnswer => ("no_answer", 0),
        Lost::BadResponse => ("bad_response", 0),
        Lost::Version => {
            log::line(log::ERROR, format_args!("helper_version_mismatch"));
            return;
        }
    };
    log::line(
        log::WARNING,
        format_args!("connection_ended reason={name} errno={errno}"),
    );
}

/// A failed receive or send on the connection, before the error is returned;
/// `EAGAIN` on a receive is `Received::Nothing` and never reaches here
/// (ADR 0004 D10, A47; ADR 0005 D7).
fn channel_failed(call: &str, errno: u16) {
    log::line(
        log::ERROR,
        format_args!("channel_failed side=agent call={call} errno={errno}"),
    );
}

/// The Network Agent's I/O: the connection and the clock (ADR 0004 D7;
/// ADR 0005 D5).
struct AgentSide {
    /// `None` while not connected. The loop then neither receives nor sends.
    channel: Option<Channel>,
    clock: Clock,
}

impl agent::ChannelIo for AgentSide {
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
