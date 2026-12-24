//! The helper loop: step A, the self-heal pass, and step B, one message, the
//! heartbeat, the boot wait limit and the notices to systemd, each with
//! readiness, R (ADR 0004 D5; ADR 0005 D5, D6;
//! docs/linux-agent-security-spec.md §4, §16, §24, §41, §53).
//!
//! The loop outlives its connections: a lost one ends the session, never the
//! process (ADR 0005 D5).

use surma_ipc as ipc;
use surma_ipc::MAX_IPC_MESSAGE;
use surma_nft as nft;
use surma_nft::Millis;

use crate::{Exit, HelperIo, Notice, Peer, Received, ServiceStatus, after, helper_status};

/// The errno of a full notify socket queue, the only error READY retries, and
/// the one after which `WATCHDOG=1` is retried early (ADR 0005 D6).
const EAGAIN: u16 = 11;
/// The errno reported for a message length that does not fit the buffer.
const EMSGSIZE: u16 = 90;

/// What the helper loop needs from its backend besides [`ipc::Backend`]
/// (ADR 0004 D5).
pub trait HelperBackend: ipc::Backend {
    /// The self-heal pass (spec §42).
    fn service(&mut self, now: Millis, committed: Option<&ipc::RulesetView<'_>>);
    /// When the next pass is due without an event.
    fn next_deadline(&self) -> Option<Millis>;
    /// Whether READY may be sent (spec §4).
    fn ready(&self) -> bool;
    /// Whether the backend has broken an invariant (spec §35).
    fn is_fatal(&self) -> bool;
}

/// Delegates to the backend's own methods (ADR 0004 D5).
impl<K: nft::Kernel> HelperBackend for nft::NftBackend<K> {
    fn service(&mut self, now: Millis, committed: Option<&ipc::RulesetView<'_>>) {
        nft::NftBackend::service(self, now, committed);
    }

    fn next_deadline(&self) -> Option<Millis> {
        nft::NftBackend::next_deadline(self)
    }

    fn ready(&self) -> bool {
        nft::NftBackend::ready(self)
    }

    fn is_fatal(&self) -> bool {
        self.fatal().is_some()
    }
}

/// Why a connection ended (ADR 0005 D5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disconnect {
    /// The peer closed it.
    Closed,
    /// A receive failed with this errno.
    RecvFailed(u16),
    /// A response could not be sent, with this errno.
    SendFailed(u16),
    /// The heartbeat timer expired (spec §41).
    Silent,
}

/// A READY that failed with `EAGAIN` (ADR 0004 D5, R).
#[derive(Clone, Copy)]
struct Retry {
    /// The first such failure.
    first_failure: Millis,
    /// When the next attempt is due.
    at: Millis,
}

/// What the loop knows of the present connection. It is dropped with it
/// (ADR 0005 D5).
struct Connection {
    /// When the heartbeat expires (spec §41).
    heartbeat_deadline: Millis,
    /// Whether a message was answered with `BAD_VERSION`.
    bad_version: bool,
    /// Whether a session was ever established.
    session: bool,
}

/// The helper's loop over its machine and backend (ADR 0004 D5; ADR 0005 D5,
/// D6).
pub struct HelperLoop<B: HelperBackend> {
    machine: ipc::Machine,
    backend: B,
    /// Whether a usable host ID was read.
    host_id: bool,
    started: Millis,
    boot_wait_limit: Millis,
    /// `None` while listening.
    connection: Option<Connection>,
    /// The earliest next accept; without meaning while connected.
    next_accept: Millis,
    /// Whether the last connection showed a peer of another protocol version
    /// (ADR 0005 D5, Version mismatch).
    other_version: bool,
    ready_sent: bool,
    retry: Option<Retry>,
    /// Whether the boot wait limit was found passed. Never reset: from then on
    /// READY no longer waits for the backend.
    limit_passed: bool,
    /// `protected` at that moment, until it is taken.
    limit_report: Option<bool>,
    extend_sent: bool,
    next_extend: Millis,
    next_watchdog: Millis,
    /// The text computed last; `None` if none was since `new` or `accepted`.
    status_computed: Option<ServiceStatus>,
    /// The text last sent successfully.
    status_sent: Option<ServiceStatus>,
    /// The earliest next attempt to send a text.
    next_status: Millis,
}

impl<B: HelperBackend> HelperLoop<B> {
    /// Starts not connected (ADR 0005 D5). `host_id` is whether a usable host
    /// ID was read, `started` when the process started, and `boot_wait_limit`
    /// the value of `helper.conf` or its default. The first accept, watchdog,
    /// status text and, if the limit needs one, `ExtendStart` are due at
    /// `started` (ADR 0005 D6).
    pub fn new(
        machine: ipc::Machine,
        backend: B,
        host_id: bool,
        started: Millis,
        boot_wait_limit: Millis,
    ) -> Self {
        HelperLoop {
            machine,
            backend,
            host_id,
            started,
            boot_wait_limit,
            connection: None,
            next_accept: started,
            other_version: false,
            ready_sent: false,
            retry: None,
            limit_passed: false,
            limit_report: None,
            extend_sent: false,
            next_extend: started,
            next_watchdog: started,
            status_computed: None,
            status_sent: None,
            next_status: started,
        }
    }

    /// Whether there is a connection (ADR 0005 D5).
    pub fn is_connected(&self) -> bool {
        self.connection.is_some()
    }

    /// Whether the caller may poll the listening socket and accept: not
    /// connected, and the time of the next accept has come (ADR 0005 D4).
    pub fn may_accept(&self, now: Millis) -> bool {
        self.connection.is_none() && now >= self.next_accept
    }

    /// A connection was accepted and passed the checks (ADR 0005 D4). To be
    /// called only while not connected. The heartbeat timer starts at `now`
    /// (spec §41), and the status text is due to be judged again. Does not
    /// touch the machine.
    pub fn accepted(&mut self, now: Millis) {
        self.connection = Some(Connection {
            heartbeat_deadline: after(now, crate::HEARTBEAT_TIMEOUT),
            bad_version: false,
            session: false,
        });
        self.other_version = false;
        self.status_computed = None;
    }

    /// A connection was accepted and closed again by the checks: the next
    /// accept is allowed `ACCEPT_INTERVAL` after `now` (ADR 0005 D4). Does not
    /// touch the machine.
    pub fn refused(&mut self, now: Millis) {
        self.next_accept = after(now, crate::ACCEPT_INTERVAL);
    }

    /// The accept itself failed for want of resources: the next is allowed
    /// `ACCEPT_RETRY` after `now` (ADR 0005 D4). Does not touch the machine.
    pub fn accept_failed(&mut self, now: Millis) {
        self.next_accept = after(now, crate::ACCEPT_RETRY);
    }

    /// Step A: R, then the self-heal pass if `events_ready` or the backend's
    /// deadline has come, then R again (ADR 0004 D5; spec §53). The same
    /// whether connected or not (ADR 0005 D5): it calls neither `io.recv` nor
    /// `io.send` and never ends a connection.
    pub fn pass(&mut self, io: &mut dyn HelperIo, events_ready: bool) -> Result<(), Exit> {
        self.readiness(io)?;
        let now = io.now();
        let due = self.backend.next_deadline().is_some_and(|d| d <= now);
        if !(events_ready || due) {
            return Ok(());
        }
        let committed = self.machine.committed();
        self.backend.service(now, committed.as_ref());
        if self.backend.is_fatal() {
            return Err(Exit::BackendFatal);
        }
        self.readiness(io)
    }

    /// Step B (ADR 0004 D5; ADR 0005 D5, D6): R; if connected, at most one
    /// message received and answered, then the heartbeat, judged only after
    /// the message (spec §53); the boot wait limit and R; `ExtendStart`; the
    /// watchdog; the status text. While not connected it calls neither
    /// `io.recv` nor `io.send`.
    ///
    /// `Some`: the connection has ended for this reason,
    /// [`ipc::Machine::disconnect`] was called, the next accept is allowed
    /// after `ACCEPT_INTERVAL`, and the caller closes the descriptor. The
    /// remaining steps have run as not connected. An `Err` of one of them is
    /// returned instead of the reason.
    pub fn message(&mut self, io: &mut dyn HelperIo) -> Result<Option<Disconnect>, Exit> {
        self.readiness(io)?;
        let mut ended = None;
        if self.is_connected() {
            ended = self.receive(io)?;
            if ended.is_none() && self.is_silent(io.now()) {
                ended = Some(Disconnect::Silent);
            }
            if ended.is_some() {
                self.disconnect(io.now());
            }
        }
        self.judge_limit(io.now());
        self.readiness(io)?;
        self.extend_start(io);
        self.watchdog(io);
        self.status_text(io);
        Ok(ended)
    }

    /// Step A, then step B if A returned `Ok` (ADR 0004 D5). Returns what
    /// [`HelperLoop::message`] returns.
    pub fn turn(
        &mut self,
        io: &mut dyn HelperIo,
        events_ready: bool,
    ) -> Result<Option<Disconnect>, Exit> {
        self.pass(io, events_ready)?;
        self.message(io)
    }

    /// `Some` exactly once, after `message` first found the boot wait limit
    /// passed while the backend was not ready: the backend's `protected` at
    /// that moment (ADR 0005 D6). It is recorded before READY is tried, so the
    /// caller asks after every turn, also one that returned `Err`.
    pub fn take_limit_reached(&mut self) -> Option<bool> {
        self.limit_report.take()
    }

    /// When the loop must run again without an event (ADR 0004 D5; ADR 0005
    /// D6). The earliest of:
    ///
    /// - the heartbeat deadline, if connected, else the next accept, if that
    ///   is later than `now`;
    /// - the next watchdog;
    /// - the next permitted status text, if the one computed last is not the
    ///   one last sent, or the peer has changed since;
    /// - the backend's deadline;
    /// - the boot wait limit, while READY still depends on it;
    /// - while READY waits for a retry, its retry time and its limit;
    /// - the next `ExtendStart`, if one is due at `now`.
    ///
    /// After a `message` at `now` that returned `Ok`, it is later than `now`
    /// unless the backend's deadline has come.
    pub fn wake_at(&self, now: Millis) -> Millis {
        let mut wake = self.next_watchdog;
        if let Some(connection) = &self.connection {
            wake = wake.min(connection.heartbeat_deadline);
        } else if self.next_accept > now {
            wake = wake.min(self.next_accept);
        }
        if self.status_computed.is_none() || self.status_computed != self.status_sent {
            wake = wake.min(self.next_status);
        }
        if let Some(deadline) = self.backend.next_deadline() {
            wake = wake.min(deadline);
        }
        if self.awaits_limit() {
            wake = wake.min(self.limit_at());
        }
        if let Some(retry) = self.retry {
            wake = wake.min(after(retry.first_failure, crate::READY_RETRY_LIMIT));
            // Without readiness R would not act on the retry time.
            if self.may_send_ready() {
                wake = wake.min(retry.at);
            }
        }
        if self.extend_by(now).is_some() {
            wake = wake.min(self.next_extend);
        }
        wake
    }

    /// Whether READY has been sent.
    pub fn ready_sent(&self) -> bool {
        self.ready_sent
    }

    /// The session state machine, to read.
    pub fn machine(&self) -> &ipc::Machine {
        &self.machine
    }

    /// The backend, to read.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The backend, to change, for example to give it the events read.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Receives at most one message and answers it. `Some`: the connection is
    /// over; the caller of this function ends it.
    fn receive(&mut self, io: &mut dyn HelperIo) -> Result<Option<Disconnect>, Exit> {
        let mut buf = [0u8; MAX_IPC_MESSAGE];
        match io.recv(&mut buf) {
            Ok(Received::Message { len, transport }) => match buf.get(..len) {
                Some(message) => self.answer(io, message, transport),
                None => Ok(Some(Disconnect::RecvFailed(EMSGSIZE))),
            },
            Ok(Received::Nothing) => Ok(None),
            Ok(Received::Closed) => Ok(Some(Disconnect::Closed)),
            Err(errno) => Ok(Some(Disconnect::RecvFailed(errno))),
        }
    }

    /// Handles a received message: stop if the backend is now fatal (nothing
    /// is sent, spec §35), send the response, restart the heartbeat if the
    /// outcome says so (spec §41), then R (ADR 0004 D5). If the response
    /// cannot be sent, the connection is over and the heartbeat stays.
    fn answer(
        &mut self,
        io: &mut dyn HelperIo,
        message: &[u8],
        transport: ipc::Transport,
    ) -> Result<Option<Disconnect>, Exit> {
        let mut out = [0u8; MAX_IPC_MESSAGE];
        let machine = &mut self.machine;
        let outcome = machine.handle(message, transport, &mut self.backend, &mut out);
        if self.backend.is_fatal() {
            return Err(Exit::BackendFatal);
        }
        let session = self.machine.state() != ipc::State::NoSession;
        if let Some(connection) = &mut self.connection {
            connection.bad_version |= outcome.status == ipc::StatusCode::BadVersion;
            connection.session |= session;
        }
        let Some(response) = out.get(..outcome.len) else {
            return Ok(Some(Disconnect::SendFailed(EMSGSIZE)));
        };
        if let Err(errno) = io.send(response) {
            return Ok(Some(Disconnect::SendFailed(errno)));
        }
        if outcome.heartbeat {
            let deadline = after(io.now(), crate::HEARTBEAT_TIMEOUT);
            if let Some(connection) = &mut self.connection {
                connection.heartbeat_deadline = deadline;
            }
        }
        self.readiness(io)?;
        Ok(None)
    }

    /// Whether the heartbeat of the present connection has expired (spec §41).
    fn is_silent(&self, now: Millis) -> bool {
        self.connection
            .as_ref()
            .is_some_and(|connection| now >= connection.heartbeat_deadline)
    }

    /// Ends the present connection: resets the conversation and keeps what
    /// describes the helper and the kernel (ADR 0005 D5).
    fn disconnect(&mut self, now: Millis) {
        self.machine.disconnect();
        self.other_version = self
            .connection
            .take()
            .is_some_and(|connection| connection.bad_version && !connection.session);
        self.next_accept = after(now, crate::ACCEPT_INTERVAL);
    }

    /// When the boot wait limit has passed (ADR 0005 D6).
    fn limit_at(&self) -> Millis {
        after(self.started, self.boot_wait_limit)
    }

    /// Whether READY still depends on the boot wait limit (ADR 0005 D6).
    fn awaits_limit(&self) -> bool {
        !self.ready_sent && !self.may_send_ready()
    }

    /// Records that the boot wait limit has passed, once, if READY still
    /// depends on it (ADR 0005 D6).
    fn judge_limit(&mut self, now: Millis) {
        if self.awaits_limit() && now >= self.limit_at() {
            self.limit_report = Some(self.backend.status().protected);
            self.limit_passed = true;
        }
    }

    /// Whether READY may be sent: the backend is ready (spec §4), or the boot
    /// wait limit was found passed (ADR 0005 D6).
    fn may_send_ready(&self) -> bool {
        self.limit_passed || self.backend.ready()
    }

    /// R (ADR 0004 D5): while READY is pending, first judge the retry limit,
    /// then send READY if it may be sent and no retry is waiting.
    fn readiness(&mut self, io: &mut dyn HelperIo) -> Result<(), Exit> {
        if self.ready_sent {
            return Ok(());
        }
        if let Some(retry) = self.retry {
            let limit = after(retry.first_failure, crate::READY_RETRY_LIMIT);
            if io.now() >= limit {
                return Err(Exit::ReadyFailed);
            }
        }
        if !self.may_send_ready() {
            return Ok(());
        }
        if let Some(retry) = self.retry {
            let now = io.now();
            if now < retry.at {
                return Ok(());
            }
        }
        match io.notify(Notice::Ready) {
            Ok(()) => {
                self.ready_sent = true;
                self.retry = None;
                Ok(())
            }
            Err(EAGAIN) => {
                let now = io.now();
                let first_failure = self.retry.map_or(now, |retry| retry.first_failure);
                self.retry = Some(Retry {
                    first_failure,
                    at: after(now, crate::READY_RETRY_INTERVAL),
                });
                Ok(())
            }
            Err(_) => Err(Exit::ReadyFailed),
        }
    }

    /// The start timeout to ask systemd for at `now`, counted from `now`:
    /// what is left of the boot wait limit, and `START_MARGIN`. `None` if
    /// there is nothing to ask for: the limit is not above the default, it was
    /// asked for already, READY was sent, or no time is left (ADR 0005 D6).
    fn extend_by(&self, now: Millis) -> Option<Millis> {
        if self.boot_wait_limit <= crate::BOOT_WAIT_DEFAULT || self.extend_sent || self.ready_sent {
            return None;
        }
        let end = after(self.limit_at(), crate::START_MARGIN);
        let left = end.0.saturating_sub(now.0);
        (left > 0).then_some(Millis(left))
    }

    /// Sends `ExtendStart` if it is due, and tries again after any failure
    /// (ADR 0005 D6).
    fn extend_start(&mut self, io: &mut dyn HelperIo) {
        let now = io.now();
        if now < self.next_extend {
            return;
        }
        let Some(left) = self.extend_by(now) else {
            return;
        };
        // A failure is ignored here; the I/O layer logs it.
        self.extend_sent = io.notify(Notice::ExtendStart(left)).is_ok();
        self.next_extend = after(io.now(), crate::EXTEND_RETRY_INTERVAL);
    }

    /// Sends the watchdog if it is due. A full queue is retried early (ADR
    /// 0005 D6).
    fn watchdog(&mut self, io: &mut dyn HelperIo) {
        if io.now() < self.next_watchdog {
            return;
        }
        // A failure is ignored here; the I/O layer logs it.
        let delay = match io.notify(Notice::Watchdog) {
            Err(EAGAIN) => crate::WATCHDOG_RETRY_INTERVAL,
            Ok(()) | Err(_) => crate::WATCHDOG_INTERVAL,
        };
        self.next_watchdog = after(io.now(), delay);
    }

    /// Computes the status text, and sends it if it is not the one last sent
    /// and the last attempt is long enough ago (ADR 0005 D6).
    fn status_text(&mut self, io: &mut dyn HelperIo) {
        let status = self.backend.status();
        let text = helper_status(self.host_id, &status, self.peer());
        self.status_computed = Some(text);
        if self.status_sent == Some(text) || io.now() < self.next_status {
            return;
        }
        // A failure is ignored here; the I/O layer logs it.
        if io.notify(Notice::Status(text)).is_ok() {
            self.status_sent = Some(text);
        }
        self.next_status = after(io.now(), crate::STATUS_INTERVAL);
    }

    /// The peer as the status text names it (ADR 0005 D6).
    fn peer(&self) -> Peer {
        if self.is_connected() {
            Peer::Connected
        } else if self.other_version {
            Peer::OtherVersion
        } else {
            Peer::None
        }
    }
}
