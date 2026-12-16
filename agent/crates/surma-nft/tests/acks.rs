//! `AckCollector`: what counts as applied, refused and ambiguous (spec §25
//! "Outcome of a batch"; ADR 0002 section 5, assumption 26 and "Public API").
//!
//! The acknowledgement is built as the kernel writes it. `nlerr` builds a
//! reply whose own header and echoed header carry the same `seq` and `pid`.

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use surma_nft::{AckCollector, ApplyFailure};

const FIRST: u32 = 100;
const ACK: u32 = 120;

fn outcome(datagrams: &[Vec<u8>]) -> Result<(), ApplyFailure> {
    let mut c = AckCollector::new(FIRST, ACK);
    for d in datagrams {
        c.feed(d);
    }
    c.finish()
}

fn ack() -> Vec<u8> {
    kernel_ack(ACK)
}

fn refused(errno: u16) -> Result<(), ApplyFailure> {
    Err(ApplyFailure::Refused { errno })
}

const AMBIGUOUS: Result<(), ApplyFailure> = Err(ApplyFailure::Ambiguous);

#[test]
fn one_ack_for_the_last_command_is_success() {
    assert_eq!(outcome(&[ack()]), Ok(()));
}

#[test]
fn a_batch_of_one_command_has_first_equal_to_ack_seq() {
    let mut c = AckCollector::new(7, 7);
    c.feed(&nlerr(0, 7, 0));
    assert_eq!(c.finish(), Ok(()));
}

#[test]
fn no_reply_at_all_is_ambiguous() {
    assert_eq!(outcome(&[]), AMBIGUOUS);
}

#[test]
fn any_negative_error_is_a_refusal_with_that_errno() {
    for errno in [1, 2, 12, 17, 22, 95, 65535] {
        assert_eq!(
            outcome(&[nlerr(-i32::from(errno), FIRST + 1, 0)]),
            refused(errno),
            "errno {errno}"
        );
    }
}

#[test]
fn an_errno_above_65535_is_reported_as_zero() {
    for error in [-65536, -70000, i32::MIN] {
        assert_eq!(outcome(&[nlerr(error, ACK, 0)]), refused(0), "{error}");
    }
}

/// An error reply echoes the whole request, so it is longer than the minimum.
#[test]
fn an_error_that_echoes_the_request_is_a_refusal() {
    let d = nlerr_with_tail(-22, FIRST + 3, 0, &[0x5a; 400]);
    assert_eq!(outcome(&[d]), refused(22));
}

#[test]
fn the_first_negative_error_wins() {
    let a = nlerr(-2, FIRST + 1, 0);
    let b = nlerr(-95, FIRST + 2, 0);
    assert_eq!(outcome(&[a.clone(), b.clone()]), refused(2));
    assert_eq!(outcome(&[[b, a].concat()]), refused(95));
}

/// ADR 0002 section 5: an ack of 0 does not mean the batch was committed, and
/// any negative error does mean that it was not.
#[test]
fn a_refusal_wins_over_everything_else() {
    let error = nlerr(-1, FIRST + 1, 0);
    let done = nlmsg(3, 0, ACK, 0, &[0; 4]);
    let garbage = vec![1, 2, 3];
    for datagrams in [
        vec![ack(), error.clone()],
        vec![error.clone(), ack()],
        vec![error.clone(), ack(), ack()],
        vec![done, error.clone()],
        vec![garbage.clone(), error.clone()],
        vec![error.clone(), garbage.clone()],
        vec![[error.clone(), garbage].concat()],
        vec![nlerr(1, ACK, 0), error.clone()],
    ] {
        assert_eq!(outcome(&datagrams), refused(1), "{datagrams:?}");
    }
    for errno_first in [true, false] {
        let mut c = AckCollector::new(FIRST, ACK);
        if errno_first {
            c.feed_errno(105);
            c.feed(&error);
        } else {
            c.feed(&error);
            c.feed_errno(105);
        }
        assert_eq!(c.finish(), refused(1));
    }
}

#[test]
fn a_negative_error_refuses_whatever_its_seq_and_pid() {
    for (seq, pid) in [(FIRST - 1, 0), (ACK + 1, 0), (ACK, 4242), (0, 1)] {
        assert_eq!(
            outcome(&[nlerr(-13, seq, pid)]),
            refused(13),
            "seq {seq} pid {pid}"
        );
    }
    // An echoed header with another seq than the reply's own.
    let other_echo = nlreply(-13, ACK, PORT_ID, 0, ACK - 1, 0, &[]);
    assert_eq!(outcome(&[other_echo]), refused(13));
}

#[test]
fn a_duplicate_ack_is_ambiguous() {
    assert_eq!(outcome(&[ack(), ack()]), AMBIGUOUS);
    assert_eq!(outcome(&[[ack(), ack()].concat()]), AMBIGUOUS);
}

#[test]
fn an_ack_for_another_command_is_ambiguous() {
    assert_eq!(outcome(&[nlerr(0, ACK - 1, 0)]), AMBIGUOUS);
    assert_eq!(outcome(&[nlerr(0, FIRST, 0)]), AMBIGUOUS);
    // Beside the right one it is still something else.
    assert_eq!(outcome(&[ack(), nlerr(0, FIRST, 0)]), AMBIGUOUS);
}

#[test]
fn a_seq_out_of_range_is_ambiguous() {
    for seq in [0, FIRST - 1, ACK + 1, u32::MAX] {
        assert_eq!(outcome(&[nlerr(0, seq, 0)]), AMBIGUOUS, "{seq}");
        assert_eq!(outcome(&[ack(), nlerr(0, seq, 0)]), AMBIGUOUS, "{seq}");
    }
}

/// ADR 0002 assumption 26: the kernel writes our port ID into the reply and
/// caps an acknowledgement, so neither pid nor flags is checked.
#[test]
fn the_pid_and_flags_of_a_reply_are_not_checked() {
    for pid in [0, 1, PORT_ID, u32::MAX] {
        for flags in [0, 0x100, 0x300] {
            for echo_pid in [0, 4242] {
                let reply = nlreply(0, ACK, pid, flags, ACK, echo_pid, &[]);
                assert_eq!(
                    outcome(&[reply]),
                    Ok(()),
                    "pid {pid} flags {flags:#x} echo pid {echo_pid}"
                );
            }
        }
    }
}

#[test]
fn an_ack_whose_echo_has_another_seq_is_ambiguous() {
    let reply = nlreply(0, ACK, PORT_ID, NLM_F_CAPPED, ACK - 1, 0, &[]);
    assert_eq!(outcome(&[reply]), AMBIGUOUS);
}

#[test]
fn a_positive_error_is_ambiguous() {
    assert_eq!(outcome(&[nlerr(1, ACK, 0)]), AMBIGUOUS);
    assert_eq!(outcome(&[ack(), nlerr(1, ACK, 0)]), AMBIGUOUS);
    assert_eq!(outcome(&[[nlerr(5, ACK, 0), ack()].concat()]), AMBIGUOUS);
}

#[test]
fn a_message_that_is_not_an_error_is_ambiguous() {
    // NLMSG_NOOP, NLMSG_DONE, NLMSG_OVERRUN and an nf_tables message.
    for ty in [1, 3, 4, nft_type(NEWTABLE), nft_type(NEWGEN)] {
        let other = nlmsg(ty, 0, ACK, 0, &[0; 20]);
        assert_eq!(outcome(std::slice::from_ref(&other)), AMBIGUOUS, "{ty}");
        assert_eq!(outcome(&[ack(), other.clone()]), AMBIGUOUS, "{ty}");
        assert_eq!(outcome(&[[ack(), other].concat()]), AMBIGUOUS, "{ty}");
    }
}

#[test]
fn a_malformed_datagram_is_ambiguous() {
    let mut too_long = ack();
    too_long[0] = 200;
    let mut too_small = ack();
    too_small[0] = 8;
    let mut zero_len = ack();
    zero_len[0] = 0;
    // An NLMSG_ERROR shorter than 16 + 20 bytes.
    let short_error = nlmsg(NLMSG_ERROR, 0, ACK, 0, &0i32.to_le_bytes());
    let cut = ack()[..24].to_vec();
    for bad in [
        vec![0; 3],
        vec![0; 15],
        too_long,
        too_small,
        zero_len,
        short_error,
        cut,
    ] {
        assert_eq!(outcome(std::slice::from_ref(&bad)), AMBIGUOUS, "{bad:?}");
        assert_eq!(outcome(&[ack(), bad.clone()]), AMBIGUOUS, "{bad:?}");
        assert_eq!(outcome(&[bad.clone(), ack()]), AMBIGUOUS, "{bad:?}");
    }
}

#[test]
fn any_receive_errno_is_ambiguous() {
    for errno in [0, 4, 11, 105] {
        let mut alone = AckCollector::new(FIRST, ACK);
        alone.feed_errno(errno);
        assert_eq!(alone.finish(), AMBIGUOUS, "{errno}");

        let mut after = AckCollector::new(FIRST, ACK);
        after.feed(&ack());
        after.feed_errno(errno);
        assert_eq!(after.finish(), AMBIGUOUS, "{errno}");

        let mut before = AckCollector::new(FIRST, ACK);
        before.feed_errno(errno);
        before.feed(&ack());
        assert_eq!(before.finish(), AMBIGUOUS, "{errno}");
    }
}
