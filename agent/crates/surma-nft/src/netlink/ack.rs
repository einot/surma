//! What counts as applied, refused and ambiguous
//! (docs/linux-agent-security-spec.md §25 "Outcome of a batch"; ADR 0002
//! section 5 and assumption 26).

use super::parse::{array, split_message};
use super::uapi::NLMSG_ERROR;
use crate::kernel::ApplyFailure;

/// The body of an `NLMSG_ERROR`: the error and the header of the request.
const ERROR_BODY_LEN: usize = 20;
/// Where the echoed header's `nlmsg_seq` is in that body.
const ECHO_SEQ_OFFSET: usize = 12;

/// Collects the replies to one batch.
///
/// `nlmsg_pid` and `nlmsg_flags` are never checked: the kernel writes the
/// command socket's own port ID and sets `NLM_F_CAPPED` on an acknowledgement.
/// That a datagram comes from the kernel is the socket layer's to check.
pub struct AckCollector {
    ack_seq: u32,
    /// The first negative error, as a positive errno.
    refusal: Option<u16>,
    acks: u32,
    /// Something was lost, malformed or unexpected.
    other: bool,
}

impl AckCollector {
    /// `first_seq` is the batch's first sequence number and `ack_seq` that of
    /// the one message that asked for an acknowledgement.
    pub fn new(first_seq: u32, ack_seq: u32) -> AckCollector {
        // Only an ack for `ack_seq` counts and every refusal counts, so the
        // start of the range decides nothing.
        let _ = first_seq;
        AckCollector {
            ack_seq,
            refusal: None,
            acks: 0,
            other: false,
        }
    }

    /// One received datagram, which may hold several messages.
    pub fn feed(&mut self, datagram: &[u8]) {
        if datagram.is_empty() {
            self.other = true;
        }
        let mut rest = datagram;
        while !rest.is_empty() {
            let Ok((message, tail)) = split_message(rest) else {
                self.other = true;
                return;
            };
            rest = tail;
            let error = array(message.body, 0).map(i32::from_ne_bytes);
            match error {
                Some(error)
                    if message.ty == NLMSG_ERROR && message.body.len() >= ERROR_BODY_LEN =>
                {
                    let echo_seq = array(message.body, ECHO_SEQ_OFFSET).map(u32::from_ne_bytes);
                    if error < 0 {
                        let errno = u16::try_from(error.unsigned_abs()).unwrap_or(0);
                        self.refusal.get_or_insert(errno);
                    } else if error == 0
                        && message.seq == self.ack_seq
                        && echo_seq == Some(self.ack_seq)
                    {
                        self.acks = self.acks.saturating_add(1);
                    } else {
                        self.other = true;
                    }
                }
                _ => self.other = true,
            }
        }
    }

    /// A receive error: a reply may have been lost.
    pub fn feed_errno(&mut self, errno: u16) {
        let _ = errno;
        self.other = true;
    }

    /// The outcome. Any negative error means nothing was committed; success
    /// needs exactly one acknowledgement and nothing else.
    pub fn finish(self) -> Result<(), ApplyFailure> {
        match self.refusal {
            Some(errno) => Err(ApplyFailure::Refused { errno }),
            None if self.acks == 1 && !self.other => Ok(()),
            None => Err(ApplyFailure::Ambiguous),
        }
    }
}
