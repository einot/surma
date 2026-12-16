//! Splitting received datagrams into messages and attributes, without trusting
//! any length (docs/linux-agent-security-spec.md §25 "Outcome of a batch" and
//! "Reading the table", §34).

use super::uapi::{NLA_HDRLEN, NLA_TYPE_MASK, NLMSG_HDRLEN};

/// A length or a structure that does not add up.
#[derive(Clone, Copy)]
pub(super) struct Malformed;

/// One netlink message; `body` is what follows the 16-byte header.
#[derive(Clone, Copy)]
pub(super) struct Message<'a> {
    pub(super) ty: u16,
    pub(super) flags: u16,
    pub(super) seq: u32,
    pub(super) body: &'a [u8],
}

/// Netlink pads messages and attributes to four bytes.
fn aligned(len: usize) -> Option<usize> {
    len.checked_add(3).map(|n| n & !3)
}

/// The bytes at `offset`, as an array.
pub(super) fn array<const N: usize>(b: &[u8], offset: usize) -> Option<[u8; N]> {
    b.get(offset..)?.first_chunk::<N>().copied()
}

/// Splits off the first message of a non-empty datagram.
pub(super) fn split_message(b: &[u8]) -> Result<(Message<'_>, &[u8]), Malformed> {
    let len = array(b, 0).map(u32::from_ne_bytes).ok_or(Malformed)?;
    let len = usize::try_from(len).map_err(|_| Malformed)?;
    let body = b.get(NLMSG_HDRLEN..len).ok_or(Malformed)?;
    let message = Message {
        ty: array(b, 4).map(u16::from_ne_bytes).ok_or(Malformed)?,
        flags: array(b, 6).map(u16::from_ne_bytes).ok_or(Malformed)?,
        seq: array(b, 8).map(u32::from_ne_bytes).ok_or(Malformed)?,
        body,
    };
    // The last message need not be padded.
    let rest = aligned(len).and_then(|n| b.get(n..)).unwrap_or(&[]);
    Ok((message, rest))
}

/// The attributes of a stream, types without their flag bits. It ends after
/// the first malformed one.
pub(super) struct Attributes<'a>(&'a [u8]);

impl<'a> Attributes<'a> {
    pub(super) fn new(stream: &'a [u8]) -> Self {
        Attributes(stream)
    }
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Result<(u16, &'a [u8]), Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        let b = self.0;
        if b.is_empty() {
            return None;
        }
        let header = array(b, 0)
            .map(u16::from_ne_bytes)
            .zip(array(b, 2).map(u16::from_ne_bytes));
        let attribute = header.and_then(|(len, ty)| {
            let len = usize::from(len);
            let value = b.get(NLA_HDRLEN..len)?;
            let rest = aligned(len).and_then(|n| b.get(n..)).unwrap_or(&[]);
            Some((ty & NLA_TYPE_MASK, value, rest))
        });
        match attribute {
            Some((ty, value, rest)) => {
                self.0 = rest;
                Some(Ok((ty, value)))
            }
            None => {
                self.0 = &[];
                Some(Err(Malformed))
            }
        }
    }
}

/// The first attribute of a type, after checking the whole stream.
pub(super) fn attribute(stream: &[u8], wanted: u16) -> Result<Option<&[u8]>, Malformed> {
    let mut found = None;
    for item in Attributes::new(stream) {
        let (ty, value) = item?;
        if ty == wanted && found.is_none() {
            found = Some(value);
        }
    }
    Ok(found)
}

/// A string attribute without its NUL.
pub(super) fn string(value: &[u8]) -> &[u8] {
    value.strip_suffix(&[0]).unwrap_or(value)
}

/// A big-endian `u32` attribute.
pub(super) fn be32(value: &[u8]) -> Result<u32, Malformed> {
    <[u8; 4]>::try_from(value)
        .map(u32::from_be_bytes)
        .map_err(|_| Malformed)
}
