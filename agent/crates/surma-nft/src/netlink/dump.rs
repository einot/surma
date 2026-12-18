//! Reading the table back (docs/linux-agent-security-spec.md §25 "Reading the
//! table", §42; ADR 0002 section 6, revisions R3 and R7, "Read requests").
//!
//! Every reply message must carry the request's sequence number; `nlmsg_pid`
//! is not checked. A truncated, malformed or unexpected reply, a timeout and a
//! receive error are all a failed read.
//! An error reply is kept apart from them ([`ReadError`]).

use alloc::string::String;
use alloc::vec::Vec;

use super::encode::{TABLE_NAME, Writer};
use super::parse::{Attributes, Malformed, Message, array, attribute, be32, split_message, string};
use super::uapi::*;
use super::{Recv, Socket};
use crate::kernel::{
    BaseChain, Hook, Observed, ObservedCapacity, ObservedChain, ObservedSet, QueryError,
};
use crate::plan::{ChainName, Policy};

/// A failure with no errno.
const FAILED: QueryError = QueryError { errno: 0 };
/// `NFT_NAME_MAXLEN` (linux/netfilter/nf_tables.h), the NUL included.
const NAME_MAX: usize = 256;
/// `NFT_USERDATA_MAXLEN` (linux/netfilter/nf_tables.h).
const COMMENT_MAX: usize = 256;
/// No dump of a table is this long.
const MAX_DUMP_DATAGRAMS: u32 = 1 << 20;

/// Why a request of a read failed. Only an error reply can make a read
/// inconsistent or a table absent (spec §25 Reading the table; ADR 0002
/// assumption 37).
#[derive(Clone, Copy)]
pub(super) enum ReadError {
    /// The kernel answered with a negative error. Only [`reply_error`] makes
    /// this.
    Reply(QueryError),
    /// Anything else: a reply that is not an answer, none at all, or a failed
    /// send or receive.
    Other(QueryError),
}

/// Never an error reply: losing the distinction fails the read.
impl From<QueryError> for ReadError {
    fn from(error: QueryError) -> ReadError {
        ReadError::Other(error)
    }
}

impl From<Malformed> for ReadError {
    fn from(_: Malformed) -> ReadError {
        ReadError::Other(FAILED)
    }
}

impl From<ReadError> for QueryError {
    fn from(error: ReadError) -> QueryError {
        match error {
            ReadError::Reply(e) | ReadError::Other(e) => e,
        }
    }
}

impl From<Malformed> for QueryError {
    fn from(_: Malformed) -> QueryError {
        FAILED
    }
}

/// The buffers of names and comments, allocated once and moved in and out of
/// [`Observed`], so that reading does not allocate (§34).
pub(super) struct Pool {
    names: Vec<String>,
    comments: Vec<Vec<u8>>,
}

impl Pool {
    /// Room for two tables: the one read at startup, which the backend keeps,
    /// and the latest.
    pub(super) fn new(capacity: ObservedCapacity) -> Pool {
        let names = capacity
            .chains
            .saturating_add(capacity.sets)
            .saturating_mul(2);
        let comments = capacity.comments.saturating_mul(2);
        Pool {
            names: (0..names)
                .map(|_| String::with_capacity(NAME_MAX))
                .collect(),
            comments: (0..comments)
                .map(|_| Vec::with_capacity(COMMENT_MAX))
                .collect(),
        }
    }

    /// Makes `out` an absent table, keeping its buffers.
    pub(super) fn reset(&mut self, out: &mut Observed) {
        let chains = out.chains.drain(..).map(|c| c.name);
        let sets = out.sets.drain(..).map(|s| s.name);
        for name in chains.chain(sets) {
            if self.names.len() < self.names.capacity() {
                self.names.push(name);
            }
        }
        for comment in out.meta_comments.drain(..) {
            if self.comments.len() < self.comments.capacity() {
                self.comments.push(comment);
            }
        }
        out.present = false;
        out.table_flags = 0;
        out.inconsistent = false;
    }

    /// A kernel name (spec §25 Reading the table; ADR 0002 R7). Another tool
    /// may choose any bytes, and such a name must not make the table
    /// unreadable: the bytes are kept exactly if they are UTF-8 without a NUL,
    /// and any other name is recorded as U+FFFD alone, which no name of the
    /// helper's holds. A name is never shortened; one longer than the kernel
    /// allows is not representable either.
    fn name(&mut self, value: &[u8]) -> String {
        let mut name = self
            .names
            .pop()
            .unwrap_or_else(|| String::with_capacity(NAME_MAX));
        name.clear();
        match core::str::from_utf8(string(value)) {
            Ok(text) if text.len() < NAME_MAX && !text.contains('\0') => name.push_str(text),
            _ => name.push(char::REPLACEMENT_CHARACTER),
        }
        name
    }

    fn comment(&mut self, text: &[u8]) -> Vec<u8> {
        let mut comment = self
            .comments
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(COMMENT_MAX));
        comment.clear();
        comment.extend_from_slice(text.get(..COMMENT_MAX).unwrap_or(text));
        comment
    }
}

/// The text of a comment in the form `nft` uses: exactly one udata attribute
/// of type 0 holding the text and a NUL. Anything else is no comment.
fn comment_text(userdata: &[u8]) -> Option<&[u8]> {
    match userdata {
        [NFTNL_UDATA_RULE_COMMENT, len, value @ ..] if usize::from(*len) == value.len() => {
            value.strip_suffix(&[0])
        }
        _ => None,
    }
}

/// The error a reply carries: an error reply if it is negative, any other
/// failure if it is not. The errno is 0 above 65535.
fn reply_error(body: &[u8]) -> ReadError {
    match array(body, 0).map(i32::from_ne_bytes) {
        Some(error) if error < 0 => ReadError::Reply(QueryError {
            errno: u16::try_from(error.unsigned_abs()).unwrap_or(0),
        }),
        _ => ReadError::Other(FAILED),
    }
}

/// A get or a dump request; its attributes are strings.
#[derive(Clone, Copy)]
pub(super) struct Request<'a> {
    pub(super) msg: u16,
    pub(super) flags: u16,
    pub(super) family: u8,
    pub(super) attributes: &'a [(u16, &'a [u8])],
}

/// Sends one request. Dumps and gets are not part of a batch.
pub(super) fn send<C: Socket>(
    socket: &mut C,
    out: &mut Vec<u8>,
    limit: usize,
    seq: u32,
    request: Request<'_>,
) -> Result<(), QueryError> {
    let Request {
        msg,
        flags,
        family,
        attributes,
    } = request;
    let mut writer = Writer::new(out, limit);
    writer
        .message(nft_type(msg), NLM_F_REQUEST | flags, seq, family, 0, |w| {
            for &(ty, value) in attributes {
                w.attr_str(ty, value)?;
            }
            Ok(())
        })
        .map_err(|_| FAILED)?;
    socket.send(out).map_err(|errno| QueryError { errno })
}

/// One datagram of a reply, waiting for it.
fn receive<'a, C: Socket>(socket: &mut C, buf: &'a mut [u8]) -> Result<&'a [u8], QueryError> {
    match socket.recv(buf, true) {
        Ok(Recv::Data {
            len,
            truncated: false,
        }) => buf.get(..len).filter(|d| !d.is_empty()).ok_or(FAILED),
        Ok(Recv::Data { .. }) => Err(FAILED),
        // The receive timeout.
        Ok(Recv::WouldBlock) => Err(QueryError { errno: EAGAIN }),
        Err(errno) => Err(QueryError { errno }),
    }
}

/// The attributes of the reply to a get, which is one message of type
/// `expected` or an error.
pub(super) fn get<'a, C: Socket>(
    socket: &mut C,
    buf: &'a mut [u8],
    seq: u32,
    expected: u16,
) -> Result<&'a [u8], ReadError> {
    let datagram = receive(socket, buf)?;
    let (message, rest) = split_message(datagram)?;
    if message.seq != seq || !rest.is_empty() {
        return Err(FAILED.into());
    }
    if message.ty == NLMSG_ERROR {
        return Err(reply_error(message.body));
    }
    if message.ty != nft_type(expected) {
        return Err(FAILED.into());
    }
    Ok(message.body.get(NFGENMSG_LEN..).ok_or(FAILED)?)
}

/// Reads a dump up to `NLMSG_DONE`, giving `visit` the family and attributes
/// of each message. Returns whether the kernel marked it interrupted.
pub(super) fn dump<C: Socket>(
    socket: &mut C,
    buf: &mut [u8],
    seq: u32,
    expected: u16,
    mut visit: impl FnMut(u8, &[u8]) -> Result<(), QueryError>,
) -> Result<bool, ReadError> {
    let mut interrupted = false;
    for _ in 0..MAX_DUMP_DATAGRAMS {
        let mut rest = receive(socket, buf)?;
        while !rest.is_empty() {
            let (message, tail): (Message<'_>, _) = split_message(rest)?;
            rest = tail;
            if message.seq != seq {
                return Err(FAILED.into());
            }
            interrupted |= message.flags & NLM_F_DUMP_INTR != 0;
            match message.ty {
                NLMSG_ERROR => return Err(reply_error(message.body)),
                NLMSG_DONE => {
                    let error = array(message.body, 0).map(i32::from_ne_bytes);
                    if error.is_some_and(|e| e < 0) {
                        return Err(reply_error(message.body));
                    }
                    return Ok(interrupted);
                }
                ty if ty == nft_type(expected) => {
                    let family = *message.body.first().ok_or(FAILED)?;
                    let attributes = message.body.get(NFGENMSG_LEN..).ok_or(FAILED)?;
                    visit(family, attributes)?;
                }
                _ => return Err(FAILED.into()),
            }
        }
    }
    Err(FAILED.into())
}

/// Whether an object's family and table attribute name `inet surma`.
pub(super) fn is_surma(family: u8, attributes: &[u8]) -> Result<bool, Malformed> {
    Ok(family == NFPROTO_INET
        && attribute(attributes, NFTA_TABLE)?.is_some_and(|t| string(t) == TABLE_NAME))
}

/// The hook number and priority of a base chain's message.
pub(super) fn chain_hook(attributes: &[u8]) -> Result<Option<(u32, i32)>, Malformed> {
    let Some(hook) = attribute(attributes, NFTA_CHAIN_HOOK)? else {
        return Ok(None);
    };
    let number = be32(attribute(hook, NFTA_HOOK_HOOKNUM)?.ok_or(Malformed)?)?;
    let priority = be32(attribute(hook, NFTA_HOOK_PRIORITY)?.ok_or(Malformed)?)?;
    Ok(Some((number, priority.cast_signed())))
}

/// A NEWCHAIN of the table.
pub(super) fn chain(
    pool: &mut Pool,
    out: &mut Observed,
    capacity: ObservedCapacity,
    attributes: &[u8],
) -> Result<(), QueryError> {
    let name = attribute(attributes, NFTA_CHAIN_NAME)?.ok_or(FAILED)?;
    let base = match chain_hook(attributes)? {
        None => None,
        Some((number, priority)) => {
            let hook = match number {
                NF_INET_LOCAL_IN => Hook::Input,
                NF_INET_LOCAL_OUT => Hook::Output,
                other => Hook::Other(other),
            };
            // Anything but drop lets packets through.
            let policy = match attribute(attributes, NFTA_CHAIN_POLICY)? {
                Some(value) if be32(value)? == NF_DROP => Policy::Drop,
                _ => Policy::Accept,
            };
            Some(BaseChain {
                hook,
                priority,
                policy,
            })
        }
    };
    if out.chains.len() < capacity.chains {
        out.chains.push(ObservedChain {
            name: pool.name(name),
            base,
            rules: 0,
        });
    }
    Ok(())
}

/// A NEWRULE of the table: counted in its chain, and its comment kept if the
/// chain is `surma_meta`.
pub(super) fn rule(
    pool: &mut Pool,
    out: &mut Observed,
    capacity: ObservedCapacity,
    attributes: &[u8],
) -> Result<(), QueryError> {
    let name = string(attribute(attributes, NFTA_RULE_CHAIN)?.ok_or(FAILED)?);
    if let Some(chain) = out.chains.iter_mut().find(|c| c.name.as_bytes() == name) {
        chain.rules = chain.rules.saturating_add(1);
    }
    if name == ChainName::Meta.as_str().as_bytes() && out.meta_comments.len() < capacity.comments {
        let text = attribute(attributes, NFTA_RULE_USERDATA)?
            .and_then(comment_text)
            .unwrap_or(&[]);
        out.meta_comments.push(pool.comment(text));
    }
    Ok(())
}

/// A NEWSET of the table.
pub(super) fn set(
    pool: &mut Pool,
    out: &mut Observed,
    capacity: ObservedCapacity,
    attributes: &[u8],
) -> Result<(), QueryError> {
    let name = attribute(attributes, NFTA_SET_NAME)?.ok_or(FAILED)?;
    let flags = attribute(attributes, NFTA_SET_FLAGS)?
        .map(be32)
        .transpose()?
        .unwrap_or(0);
    if out.sets.len() < capacity.sets {
        out.sets.push(ObservedSet {
            name: pool.name(name),
            anonymous: flags & NFT_SET_ANONYMOUS != 0,
            elements: 0,
        });
    }
    Ok(())
}

/// The elements of a NEWSETELEM that start an interval.
pub(super) fn interval_count(attributes: &[u8]) -> Result<u32, QueryError> {
    let Some(list) = attribute(attributes, NFTA_SET_ELEM_LIST_ELEMENTS)? else {
        return Ok(0);
    };
    let mut count = 0u32;
    for item in Attributes::new(list) {
        let (_, element) = item?;
        let flags = attribute(element, NFTA_SET_ELEM_FLAGS)?
            .map(be32)
            .transpose()?
            .unwrap_or(0);
        if flags & NFT_SET_ELEM_INTERVAL_END == 0 {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}
