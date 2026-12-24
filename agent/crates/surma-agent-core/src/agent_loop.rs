//! The Network Agent's own schedule: when it connects to the helper again and
//! when its loop wakes (ADR 0005 D5, D6;
//! docs/linux-agent-security-spec.md §16, §41).
//!
//! It is pure: it reads time only from its arguments and from
//! [`ChannelIo::now`].

use surma_nft::Millis;

use crate::{Answer, BEAT_INTERVAL, ChannelIo, Client, Lost, RECONNECT_INTERVAL, after};

/// The Network Agent's connection to the helper, or the time of the next
/// attempt to make one. A lost connection does not end the process
/// (ADR 0005 D5).
pub struct AgentLoop {
    /// `None`: not connected.
    client: Option<Client>,
    /// The answers the last `Client` still held when its connection ended,
    /// oldest first.
    kept: [Option<Answer>; 2],
    /// The earliest time of the next connect; meaningful only while not
    /// connected.
    next_connect: Millis,
}

impl AgentLoop {
    /// Not connected; may connect from `now` on.
    pub fn new(now: Millis) -> Self {
        AgentLoop {
            client: None,
            kept: [None; 2],
            next_connect: now,
        }
    }

    /// Not connected, and the time of the next connect has come
    /// (ADR 0005 D5).
    pub fn may_connect(&self, now: Millis) -> bool {
        self.client.is_none() && now >= self.next_connect
    }

    /// A connect failed: the next is due `RECONNECT_INTERVAL` after `now`
    /// (ADR 0005 D5).
    pub fn connect_failed(&mut self, now: Millis) {
        self.next_connect = after(now, RECONNECT_INTERVAL);
    }

    /// A connection was made. `client` is new and built from a saved ruleset
    /// read just before (ADR 0005 D5). Discards the answers left from an
    /// earlier connection.
    pub fn connected(&mut self, client: Client) {
        self.kept = [None; 2];
        self.client = Some(client);
    }

    /// The present connection's client, if connected.
    pub fn client(&self) -> Option<&Client> {
        self.client.as_ref()
    }

    /// The present connection's client, if connected.
    pub fn client_mut(&mut self) -> Option<&mut Client> {
        self.client.as_mut()
    }

    /// Calls [`Client::turn`] if connected, and nothing otherwise.
    ///
    /// `Some` means that the connection has ended, and why: the `Client` is
    /// dropped, [`AgentLoop::may_connect`] is false for
    /// [`Lost::retry_after`], and the caller closes the descriptor. The
    /// answers not yet taken are kept for [`AgentLoop::take_answer`]
    /// (ADR 0005 D5).
    pub fn turn(&mut self, io: &mut dyn ChannelIo) -> Option<Lost> {
        let client = self.client.as_mut()?;
        let lost = client.turn(io).err()?;
        // Array elements are evaluated in order, so the oldest comes first.
        self.kept = [client.take_answer(), client.take_answer()];
        self.client = None;
        self.next_connect = after(io.now(), lost.retry_after());
        Some(lost)
    }

    /// Removes and returns the oldest answer not yet taken: the present
    /// client's while connected, and after the end of a connection those it
    /// left (ADR 0004 D7 Answers). The caller calls this until it returns
    /// `None` after every turn, also one that returned `Some`.
    pub fn take_answer(&mut self) -> Option<Answer> {
        if let Some(client) = &mut self.client {
            return client.take_answer();
        }
        let [first, second] = &mut self.kept;
        let oldest = first.take();
        *first = second.take();
        oldest
    }

    /// When the loop must run next: at [`Client::wake_at`] if connected, or
    /// at the next connect if not, but never later than `now` +
    /// `BEAT_INTERVAL` (ADR 0005 D6). It may lie in the past.
    pub fn wake_at(&self, now: Millis) -> Millis {
        let beat = after(now, BEAT_INTERVAL);
        let due = match &self.client {
            Some(client) => client.wake_at(),
            None => Some(self.next_connect),
        };
        due.map_or(beat, |due| due.min(beat))
    }
}
