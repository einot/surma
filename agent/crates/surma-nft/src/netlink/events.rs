//! What an nftables change notification tells the backend
//! (docs/linux-agent-security-spec.md §42 "Changes by other tools"; ADR 0002
//! "Public API" and assumption 23).

use super::parse::{Malformed, Message, attribute, be32, split_message, string};
use super::uapi::{
    NFGENMSG_LEN, NFNL_SUBSYS_NFTABLES, NFPROTO_INET, NFT_MSG_DELCHAIN, NFT_MSG_DELTABLE,
    NFT_MSG_NEWCHAIN, NFT_MSG_NEWGEN, NFT_MSG_NEWTABLE, NFTA_GEN_ID, NFTA_TABLE,
};
use crate::kernel::Events;

fn classify_message(message: &Message<'_>, into: &mut Events) -> Result<(), Malformed> {
    let [subsystem, msg] = message.ty.to_be_bytes();
    if u16::from(subsystem) != NFNL_SUBSYS_NFTABLES {
        return Err(Malformed);
    }
    let msg = u16::from(msg);
    let family = *message.body.first().ok_or(Malformed)?;
    let attributes = message.body.get(NFGENMSG_LEN..).ok_or(Malformed)?;
    if msg == NFT_MSG_NEWGEN {
        let id = attribute(attributes, NFTA_GEN_ID)?.ok_or(Malformed)?;
        into.generation = Some(be32(id)?);
        return Ok(());
    }
    // Attribute 1 of every other message is the table's name. The event's
    // port ID and sequence number are those of whoever made the change.
    let table = attribute(attributes, NFTA_TABLE)?.ok_or(Malformed)?;
    if family == NFPROTO_INET && string(table) == b"surma" {
        into.surma_touched = true;
    } else if [
        NFT_MSG_NEWTABLE,
        NFT_MSG_DELTABLE,
        NFT_MSG_NEWCHAIN,
        NFT_MSG_DELCHAIN,
    ]
    .contains(&msg)
    {
        into.foreign_chains_touched = true;
    }
    Ok(())
}

/// Adds what one datagram says to `into`; it only ever sets fields. A datagram
/// that cannot be parsed sets `overrun`, which makes the backend read
/// everything, as for lost events.
pub fn classify_events(datagram: &[u8], into: &mut Events) {
    if datagram.is_empty() {
        into.overrun = true;
    }
    let mut rest = datagram;
    while !rest.is_empty() {
        let Ok((message, tail)) = split_message(rest) else {
            into.overrun = true;
            return;
        };
        rest = tail;
        if classify_message(&message, into).is_err() {
            into.overrun = true;
        }
    }
}
