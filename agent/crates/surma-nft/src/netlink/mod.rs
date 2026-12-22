//! The netlink codec: [`NetlinkKernel`] implements [`Kernel`] over the
//! byte-level [`Socket`] trait (docs/linux-agent-security-spec.md §25, §27,
//! §42; ADR 0002 sections 2, 5, 6 and 7, revision R3, "Netlink encoding").

mod ack;
mod dump;
mod encode;
mod events;
mod parse;
mod uapi;

use alloc::vec;
use alloc::vec::Vec;

use surma_ipc::ruleset::Limits;

pub use ack::AckCollector;
pub use encode::{encode_batch, max_batch_len};
pub use events::classify_events;

use crate::config::Host;
use crate::kernel::{
    ApplyFailure, Batch, Events, Kernel, Observed, ObservedCapacity, QueryError, observed_capacity,
};
use dump::{Pool, ReadError};
use uapi::*;

/// Holds any dump datagram, and an error reply that echoes the largest request
/// the helper sends (under 20 KiB).
const RECV_BUFFER_LEN: usize = 64 * 1024;
/// How many queued notifications one pass reads at most. The rest stay queued
/// and count as lost, which leads to a full read.
const MAX_EVENT_DATAGRAMS: u32 = 1 << 16;
/// A dump of all chains that keeps being interrupted is used as it is.
const FOREIGN_ATTEMPTS: u8 = 3;

/// One netlink datagram socket.
///
/// Requirement on implementations (spec §25 "Outcome of a batch", §27; ADR
/// 0002 assumption 26): only datagrams whose sender port ID is 0, the
/// kernel's, SHALL be passed on by [`Socket::recv`]. A datagram from any other
/// sender is discarded, and a datagram without a netlink sender address is a
/// receive error. This crate does not and cannot check the sender.
pub trait Socket {
    /// Sends one datagram to the kernel. The error is the errno.
    fn send(&mut self, datagram: &[u8]) -> Result<(), u16>;
    /// Receives one kernel-sent datagram into `buf`. With `wait`, blocks up to
    /// the socket's receive timeout. The error is the errno.
    fn recv(&mut self, buf: &mut [u8], wait: bool) -> Result<Recv, u16>;
}

/// The socket that receives nf_tables events (ADR 0002, U1). The errors are
/// errnos.
pub trait EventSocket: Socket {
    /// Leaves the nf_tables group. Datagrams already queued stay queued. No
    /// effect if the socket is not in the group.
    fn leave(&mut self) -> Result<(), u16>;
    /// Joins the nf_tables group. No effect if the socket is in it.
    fn join(&mut self) -> Result<(), u16>;
}

/// What a receive gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recv {
    /// `len` bytes of the buffer; `truncated` if the datagram was longer.
    Data { len: usize, truncated: bool },
    /// Nothing is queued, or the timeout passed.
    WouldBlock,
}

/// [`Kernel`] over two `NETLINK_NETFILTER` sockets: one for batches and
/// queries, one for change notifications.
pub struct NetlinkKernel<C: Socket, E: EventSocket> {
    command: C,
    events: E,
    /// The bound of the limits; `send_buf` never grows beyond it.
    max_len: usize,
    send_buf: Vec<u8>,
    recv_buf: Vec<u8>,
    /// The next sequence number.
    seq: u32,
    capacity: ObservedCapacity,
    pool: Pool,
}

impl<C: Socket, E: EventSocket> NetlinkKernel<C, E> {
    pub fn new(command: C, events: E, limits: Limits, host: &Host) -> Self {
        let max_len = max_batch_len(limits, host);
        let capacity = observed_capacity(limits);
        NetlinkKernel {
            command,
            events,
            max_len,
            send_buf: Vec::with_capacity(max_len),
            recv_buf: vec![0; RECV_BUFFER_LEN],
            seq: 1,
            capacity,
            pool: Pool::new(capacity),
        }
    }

    /// The socket that receives nf_tables events, for poll() in the
    /// agent's loop (ADR 0004 D2, D6).
    pub fn event_socket(&self) -> &E {
        &self.events
    }

    /// Encodes a batch into the send buffer. A batch that cannot be encoded is
    /// never sent. Returns the first sequence number and what was encoded.
    fn encode(
        &mut self,
        batch: &Batch<'_>,
        commit: bool,
    ) -> Result<(u32, encode::Encoded), ApplyFailure> {
        let first_seq = self.seq;
        let encoded = encode::encode(batch, first_seq, &mut self.send_buf, self.max_len, commit)?;
        self.seq = encoded.next_seq;
        Ok((first_seq, encoded))
    }

    /// Sends the encoded batch and reads every reply to it (§25 Outcome of a
    /// batch). Touches the command socket only.
    fn exchange(&mut self, first_seq: u32, encoded: &encode::Encoded) -> Result<(), ApplyFailure> {
        self.command
            .send(&self.send_buf)
            .map_err(|errno| ApplyFailure::Refused { errno })?;

        // The kernel has queued every reply before `send` returned.
        let mut acks = AckCollector::new(first_seq, encoded.ack_seq);
        for _ in 0..encoded.messages.saturating_add(64) {
            match self.command.recv(&mut self.recv_buf, false) {
                Ok(Recv::WouldBlock) => return acks.finish(),
                Ok(Recv::Data { len, truncated }) => {
                    match self.recv_buf.get(..len).filter(|_| !truncated) {
                        Some(datagram) => acks.feed(datagram),
                        None => acks.feed_errno(EMSGSIZE),
                    }
                }
                // Replies were lost, but a refusal may still be queued.
                Err(ENOBUFS) => acks.feed_errno(ENOBUFS),
                Err(errno) => {
                    acks.feed_errno(errno);
                    return acks.finish();
                }
            }
        }
        // More replies than the batch can cause.
        acks.feed_errno(0);
        acks.finish()
    }

    /// Sends a get or dump request and returns its sequence number.
    fn request(
        &mut self,
        msg: u16,
        flags: u16,
        family: u8,
        attributes: &[(u16, &[u8])],
    ) -> Result<u32, QueryError> {
        let seq = self.seq;
        self.seq = seq.wrapping_add(1);
        let request = dump::Request {
            msg,
            flags,
            family,
            attributes,
        };
        dump::send(
            &mut self.command,
            &mut self.send_buf,
            self.max_len,
            seq,
            request,
        )?;
        Ok(seq)
    }

    /// Fills `out`, which is reset, with the table. Returns whether a dump was
    /// interrupted. The rule and set dumps name the table, so that the kernel
    /// filters them (ADR 0002 R3); every dumped object is filtered here again
    /// (spec §25 Reading the table).
    fn read_objects(&mut self, out: &mut Observed) -> Result<bool, ReadError> {
        let table = [(NFTA_TABLE, encode::TABLE_NAME)];
        let seq = self.request(NFT_MSG_GETTABLE, 0, NFPROTO_INET, &table)?;
        match dump::get(&mut self.command, &mut self.recv_buf, seq, NFT_MSG_NEWTABLE) {
            Ok(attributes) => {
                out.present = true;
                out.table_flags = parse::attribute(attributes, NFTA_TABLE_FLAGS)?
                    .map(parse::be32)
                    .transpose()?
                    .unwrap_or(0);
            }
            Err(ReadError::Reply(QueryError { errno: ENOENT })) => return Ok(false),
            Err(e) => return Err(e),
        }

        let capacity = self.capacity;
        let seq = self.request(NFT_MSG_GETCHAIN, NLM_F_DUMP, NFPROTO_INET, &[])?;
        let pool = &mut self.pool;
        let mut interrupted = dump::dump(
            &mut self.command,
            &mut self.recv_buf,
            seq,
            NFT_MSG_NEWCHAIN,
            |family, attributes| {
                if dump::is_surma(family, attributes)? {
                    dump::chain(pool, out, capacity, attributes)?;
                }
                Ok(())
            },
        )?;

        let seq = self.request(NFT_MSG_GETRULE, NLM_F_DUMP, NFPROTO_INET, &table)?;
        let pool = &mut self.pool;
        interrupted |= dump::dump(
            &mut self.command,
            &mut self.recv_buf,
            seq,
            NFT_MSG_NEWRULE,
            |family, attributes| {
                if dump::is_surma(family, attributes)? {
                    dump::rule(pool, out, capacity, attributes)?;
                }
                Ok(())
            },
        )?;

        let seq = self.request(NFT_MSG_GETSET, NLM_F_DUMP, NFPROTO_INET, &table)?;
        let pool = &mut self.pool;
        interrupted |= dump::dump(
            &mut self.command,
            &mut self.recv_buf,
            seq,
            NFT_MSG_NEWSET,
            |family, attributes| {
                if dump::is_surma(family, attributes)? {
                    dump::set(pool, out, capacity, attributes)?;
                }
                Ok(())
            },
        )?;

        // A name that is not the kernel's bytes cannot be asked for; it is
        // another tool's set, which differs from the target by its name.
        for set in out
            .sets
            .iter_mut()
            .filter(|s| !s.anonymous && !s.name.contains(char::REPLACEMENT_CHARACTER))
        {
            let attributes = [
                (NFTA_TABLE, encode::TABLE_NAME),
                (NFTA_SET_ELEM_LIST_SET, set.name.as_bytes()),
            ];
            let seq = self.request(NFT_MSG_GETSETELEM, NLM_F_DUMP, NFPROTO_INET, &attributes)?;
            let mut count = 0u32;
            interrupted |= dump::dump(
                &mut self.command,
                &mut self.recv_buf,
                seq,
                NFT_MSG_NEWSETELEM,
                |family, attributes| {
                    if dump::is_surma(family, attributes)? {
                        count = count.saturating_add(dump::interval_count(attributes)?);
                    }
                    Ok(())
                },
            )?;
            set.elements = count;
        }
        Ok(interrupted)
    }
}

impl<C: Socket, E: EventSocket> Kernel for NetlinkKernel<C, E> {
    fn generation(&mut self) -> Result<u32, QueryError> {
        let seq = self.request(NFT_MSG_GETGEN, 0, NFPROTO_UNSPEC, &[])?;
        let attributes = dump::get(&mut self.command, &mut self.recv_buf, seq, NFT_MSG_NEWGEN)?;
        let id = parse::attribute(attributes, NFTA_GEN_ID)?.ok_or(QueryError { errno: 0 })?;
        Ok(parse::be32(id)?)
    }

    fn probe(&mut self, batch: &Batch<'_>) -> Result<(), ApplyFailure> {
        let (first_seq, encoded) = self.encode(batch, false)?;
        self.exchange(first_seq, &encoded)
    }

    /// Spec §25 steps 1 to 4; ADR 0002 `NetlinkKernel::apply`. After a
    /// successful or failed `leave`, the only code before `join` is the
    /// expression that computes `outcome`; `join` runs once, on every path.
    fn apply(&mut self, batch: &Batch<'_>) -> Result<(), ApplyFailure> {
        // Step 1: a batch that cannot be encoded touches neither socket.
        let (first_seq, encoded) = self.encode(batch, true)?;
        // Step 2: if leaving fails nothing is sent.
        let outcome = match self.events.leave() {
            Ok(()) => self.exchange(first_seq, &encoded),
            Err(errno) => Err(ApplyFailure::Refused { errno }),
        };
        // Step 4: whatever the outcome, once, never retried.
        match self.events.join() {
            Ok(()) => outcome,
            Err(errno) => Err(ApplyFailure::EventsLost { errno }),
        }
    }

    fn read_table(&mut self, out: &mut Observed) -> Result<(), QueryError> {
        let before = self.generation()?;
        self.pool.reset(out);
        let read = self.read_objects(out);
        let changed = self.generation()? != before;
        match read {
            Ok(interrupted) => out.inconsistent = interrupted || changed,
            // An error reply, for example for a set that was deleted while the
            // table was read. Any other failure fails the read, whatever the
            // generation (§25).
            Err(ReadError::Reply(_)) if changed => out.inconsistent = true,
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    fn foreign_base_chains(&mut self) -> Result<u16, QueryError> {
        let mut count = 0u16;
        for _ in 0..FOREIGN_ATTEMPTS {
            count = 0;
            let seq = self.request(NFT_MSG_GETCHAIN, NLM_F_DUMP, NFPROTO_UNSPEC, &[])?;
            let interrupted = dump::dump(
                &mut self.command,
                &mut self.recv_buf,
                seq,
                NFT_MSG_NEWCHAIN,
                |family, attributes| {
                    let filtering = [NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6].contains(&family);
                    let on_our_hooks = dump::chain_hook(attributes)?.is_some_and(|(hook, _)| {
                        hook == NF_INET_LOCAL_IN || hook == NF_INET_LOCAL_OUT
                    });
                    if filtering && on_our_hooks && !dump::is_surma(family, attributes)? {
                        count = count.saturating_add(1);
                    }
                    Ok(())
                },
            )?;
            if !interrupted {
                break;
            }
        }
        Ok(count)
    }

    fn drain_events(&mut self) -> Result<Events, QueryError> {
        let mut events = Events {
            surma_touched: false,
            foreign_chains_touched: false,
            overrun: false,
            generation: None,
        };
        for _ in 0..MAX_EVENT_DATAGRAMS {
            match self.events.recv(&mut self.recv_buf, false) {
                Ok(Recv::WouldBlock) => return Ok(events),
                Ok(Recv::Data { len, truncated }) => {
                    match self.recv_buf.get(..len).filter(|_| !truncated) {
                        Some(datagram) => classify_events(datagram, &mut events),
                        None => events.overrun = true,
                    }
                }
                Err(ENOBUFS) => events.overrun = true,
                Err(errno) => return Err(QueryError { errno }),
            }
        }
        events.overrun = true;
        Ok(events)
    }
}
