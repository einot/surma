//! The I/O through which the helper loop and the client reach the clock, the
//! channel and the notify socket (ADR 0004 D5, D7, D8;
//! docs/linux-agent-security-spec.md §16).

use surma_ipc as ipc;
use surma_nft::Millis;

use crate::Notice;

/// What one receive gave (ADR 0004 D5; spec §16 Receiving).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received {
    /// One message of `len` bytes at the start of the buffer, and the facts
    /// of the receive.
    Message {
        len: usize,
        transport: ipc::Transport,
    },
    /// Nothing was waiting.
    Nothing,
    /// End of file: the other end has gone (spec §16, §41).
    Closed,
}

/// One end of the IPC channel and the clock (ADR 0004 D5, D7).
pub trait ChannelIo {
    /// The monotonic clock in milliseconds (ADR 0004 A32).
    fn now(&mut self) -> Millis;
    /// One non-blocking receive into `buf`. The error is the errno.
    fn recv(&mut self, buf: &mut [u8; ipc::MAX_IPC_MESSAGE]) -> Result<Received, u16>;
    /// One non-blocking send of the whole message. The error is the errno.
    fn send(&mut self, message: &[u8]) -> Result<(), u16>;
}

/// The helper's I/O: its channel end and the notify socket (ADR 0004 D5, D8).
pub trait HelperIo: ChannelIo {
    /// Sends one notice. The error is the errno; `EAGAIN` (11) means the
    /// notify socket's queue is full.
    fn notify(&mut self, notice: Notice) -> Result<(), u16>;
}
