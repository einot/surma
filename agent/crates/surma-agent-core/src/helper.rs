//! The helper loop: step A, the self-heal pass, and step B, one message, the
//! heartbeat and the watchdog, each with readiness, R (ADR 0004 D5;
//! docs/linux-agent-security-spec.md §16, §24, §41, §53).

use surma_ipc as ipc;
use surma_ipc::MAX_IPC_MESSAGE;
use surma_nft as nft;
use surma_nft::Millis;

use crate::{Exit, HelperIo, Notice, Received, after};

/// The errno of a full notify socket queue, the only error READY retries.
const EAGAIN: u16 = 11;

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

/// A READY that failed with `EAGAIN` (ADR 0004 D5, R).
#[derive(Clone, Copy)]
struct Retry {
    /// The first such failure.
    first_failure: Millis,
    /// When the next attempt is due.
    at: Millis,
}

/// The helper's loop over its machine and backend (ADR 0004 D5).
pub struct HelperLoop<B: HelperBackend> {
    machine: ipc::Machine,
    backend: B,
    /// When the heartbeat expires (spec §41).
    heartbeat_deadline: Millis,
    next_watchdog: Millis,
    ready_sent: bool,
    retry: Option<Retry>,
}

impl<B: HelperBackend> HelperLoop<B> {
    /// Sets the heartbeat deadline to `now + HEARTBEAT_TIMEOUT` and the next
    /// watchdog to `now` (ADR 0004 D5).
    pub fn new(machine: ipc::Machine, backend: B, now: Millis) -> Self {
        HelperLoop {
            machine,
            backend,
            heartbeat_deadline: after(now, crate::HEARTBEAT_TIMEOUT),
            next_watchdog: now,
            ready_sent: false,
            retry: None,
        }
    }

    /// Step A: R, then the self-heal pass if `events_ready` or the backend's
    /// deadline has come, then R again (ADR 0004 D5; spec §53). Calls neither
    /// `io.recv` nor `io.send`.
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

    /// Step B: R, at most one message received and answered, then the
    /// heartbeat, judged only after the message (spec §53), then the
    /// watchdog (ADR 0004 D5).
    pub fn message(&mut self, io: &mut dyn HelperIo) -> Result<(), Exit> {
        self.readiness(io)?;
        let mut buf = [0u8; MAX_IPC_MESSAGE];
        match io.recv(&mut buf) {
            Ok(Received::Message { len, transport }) => {
                self.answer(io, &buf, len, transport)?;
            }
            Ok(Received::Nothing) => {}
            Ok(Received::Closed) => return Err(Exit::ChannelClosed),
            Err(_) => return Err(Exit::ChannelFailed),
        }
        if io.now() >= self.heartbeat_deadline {
            return Err(Exit::HelperHeartbeat);
        }
        if io.now() >= self.next_watchdog {
            // A failed WATCHDOG=1 is ignored here; the I/O layer logs it.
            let _ = io.notify(Notice::Watchdog);
            self.next_watchdog = after(io.now(), crate::WATCHDOG_INTERVAL);
        }
        Ok(())
    }

    /// Step A, then step B if A returned `Ok` (ADR 0004 D5).
    pub fn turn(&mut self, io: &mut dyn HelperIo, events_ready: bool) -> Result<(), Exit> {
        self.pass(io, events_ready)?;
        self.message(io)
    }

    /// The earliest of the heartbeat deadline, the next watchdog, the
    /// backend's deadline and, while READY waits for a retry, the earlier of
    /// its retry time and its limit (ADR 0004 D5).
    pub fn wake_at(&self) -> Millis {
        let mut wake = self.heartbeat_deadline.min(self.next_watchdog);
        if let Some(deadline) = self.backend.next_deadline() {
            wake = wake.min(deadline);
        }
        if let Some(retry) = self.retry {
            let limit = after(retry.first_failure, crate::READY_RETRY_LIMIT);
            wake = wake.min(retry.at.min(limit));
        }
        wake
    }

    /// Whether READY has been sent.
    pub fn ready_sent(&self) -> bool {
        self.ready_sent
    }

    pub fn machine(&self) -> &ipc::Machine {
        &self.machine
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// D5 B.2 for a received message: handle it, stop if the backend is now
    /// fatal (nothing is sent, spec §35), send the response, restart the
    /// heartbeat if the outcome says so (spec §41), then R.
    fn answer(
        &mut self,
        io: &mut dyn HelperIo,
        buf: &[u8; MAX_IPC_MESSAGE],
        len: usize,
        transport: ipc::Transport,
    ) -> Result<(), Exit> {
        let message = buf.get(..len).ok_or(Exit::ChannelFailed)?;
        let mut out = [0u8; MAX_IPC_MESSAGE];
        let machine = &mut self.machine;
        let outcome = machine.handle(message, transport, &mut self.backend, &mut out);
        if self.backend.is_fatal() {
            return Err(Exit::BackendFatal);
        }
        let response = out.get(..outcome.len).ok_or(Exit::ChannelFailed)?;
        io.send(response).map_err(|_| Exit::ChannelFailed)?;
        if outcome.heartbeat {
            self.heartbeat_deadline = after(io.now(), crate::HEARTBEAT_TIMEOUT);
        }
        self.readiness(io)
    }

    /// R (ADR 0004 D5): while READY is pending, first judge the retry limit,
    /// then send READY if the backend is ready and no retry is waiting.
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
        if !self.backend.ready() {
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
}
