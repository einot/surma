//! Netlink framing, attributes and the nf_tables literals of the oracles and
//! seed builders (Linux v5.15 UAPI; docs/linux-agent-security-spec.md §25,
//! §27, §42; ADR 0002). Every number here is a literal: nothing is taken from
//! surma-nft, which is only ever the code under test.

/// The netlink header: `len u32, type u16, flags u16, seq u32, pid u32`, in
/// host order.
pub(crate) const HDR_LEN: usize = 16;

pub(crate) const NOOP: u16 = 1;
pub(crate) const ERROR: u16 = 2;
pub(crate) const DONE: u16 = 3;

pub(crate) const REQUEST: u16 = 0x1;
pub(crate) const MULTI: u16 = 0x2;
pub(crate) const REQUEST_DUMP: u16 = 0x301;
pub(crate) const DUMP_INTR: u16 = 0x10;

const TYPE_MASK: u16 = 0x3fff;
const NESTED: u16 = 0x8000;

/// The nf_tables subsystem.
pub(crate) const SUBSYS: u16 = 10;

pub(crate) const NEWTABLE: u16 = 0;
pub(crate) const GETTABLE: u16 = 1;
pub(crate) const DELTABLE: u16 = 2;
pub(crate) const NEWCHAIN: u16 = 3;
pub(crate) const GETCHAIN: u16 = 4;
pub(crate) const DELCHAIN: u16 = 5;
pub(crate) const NEWRULE: u16 = 6;
pub(crate) const GETRULE: u16 = 7;
pub(crate) const NEWSET: u16 = 9;
pub(crate) const GETSET: u16 = 10;
pub(crate) const NEWSETELEM: u16 = 12;
pub(crate) const GETSETELEM: u16 = 13;
pub(crate) const NEWGEN: u16 = 15;
pub(crate) const GETGEN: u16 = 16;

/// Attribute 1 of every message that names a table.
pub(crate) const TABLE_NAME: u16 = 1;
pub(crate) const TABLE_FLAGS: u16 = 2;
pub(crate) const CHAIN_NAME: u16 = 3;
pub(crate) const CHAIN_HOOK: u16 = 4;
pub(crate) const CHAIN_POLICY: u16 = 5;
pub(crate) const HOOK_NUM: u16 = 1;
pub(crate) const HOOK_PRIORITY: u16 = 2;
pub(crate) const RULE_CHAIN: u16 = 2;
pub(crate) const RULE_USERDATA: u16 = 7;
pub(crate) const SET_NAME: u16 = 2;
pub(crate) const SET_FLAGS: u16 = 3;
pub(crate) const ELEM_KEY: u16 = 1;
pub(crate) const ELEM_FLAGS: u16 = 3;
pub(crate) const LIST_SET: u16 = 2;
pub(crate) const LIST_ELEMENTS: u16 = 3;
pub(crate) const LIST_ELEM: u16 = 1;
pub(crate) const GEN_ID: u16 = 1;
pub(crate) const GEN_PROC_PID: u16 = 2;
pub(crate) const GEN_PROC_NAME: u16 = 3;

pub(crate) const FAMILY_UNSPEC: u8 = 0;
pub(crate) const FAMILY_INET: u8 = 1;
pub(crate) const FAMILY_IPV4: u8 = 2;
pub(crate) const FAMILY_ARP: u8 = 3;
pub(crate) const FAMILY_NETDEV: u8 = 5;
pub(crate) const FAMILY_IPV6: u8 = 10;

pub(crate) const ENOENT: u16 = 2;
pub(crate) const ENOBUFS: u16 = 105;

/// The table's name, and as a string attribute's value.
pub(crate) const SURMA: &[u8] = b"surma";
pub(crate) const SURMA_NUL: &[u8] = b"surma\0";

/// The `nlmsg_type` of an nf_tables message.
pub(crate) const fn nft(msg: u16) -> u16 {
    (SUBSYS << 8) | msg
}

/// A framing defect: a header or an attribute that does not fit.
pub(crate) struct Defect;

pub(crate) fn ne_u16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..)?.first_chunk::<2>()?;
    Some(u16::from_ne_bytes(*s))
}

pub(crate) fn ne_u32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..)?.first_chunk::<4>()?;
    Some(u32::from_ne_bytes(*s))
}

pub(crate) fn ne_i32(b: &[u8], at: usize) -> Option<i32> {
    let s = b.get(at..)?.first_chunk::<4>()?;
    Some(i32::from_ne_bytes(*s))
}

/// A little-endian u32 of the input; missing bytes are 0.
pub(crate) fn le_u32_padded(data: &[u8], at: usize) -> u32 {
    let mut b = [0u8; 4];
    for (i, out) in b.iter_mut().enumerate() {
        *out = data.get(at + i).copied().unwrap_or(0);
    }
    u32::from_le_bytes(b)
}

/// A big-endian integer attribute: exactly four bytes.
pub(crate) fn be32(value: &[u8]) -> Option<u32> {
    let a = <[u8; 4]>::try_from(value).ok()?;
    Some(u32::from_be_bytes(a))
}

/// A string attribute's value: the bytes minus one trailing NUL, if present.
pub(crate) fn string(value: &[u8]) -> &[u8] {
    value.strip_suffix(&[0]).unwrap_or(value)
}

/// The errno of a negative error: its magnitude, or 0 if that is above 65535.
pub(crate) fn errno(error: i32) -> u16 {
    u16::try_from(i64::from(error).unsigned_abs()).unwrap_or(0)
}

/// One framed message.
pub(crate) struct Msg<'a> {
    pub(crate) len: usize,
    pub(crate) ty: u16,
    pub(crate) flags: u16,
    pub(crate) seq: u32,
    pub(crate) pid: u32,
    /// What follows the 16-byte header, up to `len`.
    pub(crate) body: &'a [u8],
}

/// Splits the first message off a non-empty datagram: at least 16 bytes
/// left and `16 <= nlmsg_len <= remaining`. The rest starts at `nlmsg_len`
/// rounded up to 4, and is empty if that is past the end.
pub(crate) fn split(b: &[u8]) -> Result<(Msg<'_>, &[u8]), Defect> {
    let (Some(len), Some(ty), Some(flags), Some(seq), Some(pid)) = (
        ne_u32(b, 0),
        ne_u16(b, 4),
        ne_u16(b, 6),
        ne_u32(b, 8),
        ne_u32(b, 12),
    ) else {
        return Err(Defect);
    };
    let len = usize::try_from(len).map_err(|_| Defect)?;
    if !(HDR_LEN..=b.len()).contains(&len) {
        return Err(Defect);
    }
    let body = b.get(HDR_LEN..len).ok_or(Defect)?;
    let next = (len + 3) & !3;
    let tail = b.get(next..).unwrap_or(&[]);
    let m = Msg {
        len,
        ty,
        flags,
        seq,
        pid,
        body,
    };
    Ok((m, tail))
}

/// Attribute types (without the flag bits) and values.
pub(crate) type Attrs<'a> = Vec<(u16, &'a [u8])>;

/// The attributes of a stream before its first defect, and whether there was
/// one. An attribute has a header of 4 bytes and `4 <= len <= remaining`; the
/// next one is at `len` rounded up to 4.
pub(crate) fn attrs_prefix(stream: &[u8]) -> (Attrs<'_>, bool) {
    let mut out = Vec::new();
    let mut rest = stream;
    while !rest.is_empty() {
        let (Some(len), Some(ty)) = (ne_u16(rest, 0), ne_u16(rest, 2)) else {
            return (out, true);
        };
        let len = usize::from(len);
        if !(4..=rest.len()).contains(&len) {
            return (out, true);
        }
        let Some(value) = rest.get(4..len) else {
            return (out, true);
        };
        out.push((ty & TYPE_MASK, value));
        rest = rest.get((len + 3) & !3..).unwrap_or(&[]);
    }
    (out, false)
}

/// The attributes of a stream: a header of 4 bytes, `4 <= len <= remaining`,
/// the next one at `len` rounded up to 4. `None` if any is malformed.
pub(crate) fn attrs(stream: &[u8]) -> Option<Attrs<'_>> {
    match attrs_prefix(stream) {
        (out, false) => Some(out),
        (_, true) => None,
    }
}

/// The values of every attribute of a type, in order.
pub(crate) fn values<'a>(attrs: &[(u16, &'a [u8])], ty: u16) -> Vec<&'a [u8]> {
    attrs
        .iter()
        .filter(|(t, _)| *t == ty)
        .map(|(_, v)| *v)
        .collect()
}

/// The first attribute of a type.
pub(crate) fn first<'a>(attrs: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    attrs.iter().find(|(t, _)| *t == ty).map(|(_, v)| *v)
}

/// How many attributes have the type.
pub(crate) fn count(attrs: &[(u16, &[u8])], ty: u16) -> usize {
    attrs.iter().filter(|(t, _)| *t == ty).count()
}

/// Overwrites `nlmsg_seq` of every framed message of a datagram, stopping at
/// a defect.
pub(crate) fn stamp(datagram: &mut [u8], seq: u32) {
    let mut at = 0usize;
    while let Some(rest) = datagram.get(at..) {
        let consumed = match split(rest) {
            Ok((_, tail)) => rest.len() - tail.len(),
            Err(Defect) => return,
        };
        let Some(slot) = datagram.get_mut(at + 8..at + 12) else {
            return;
        };
        slot.copy_from_slice(&seq.to_ne_bytes());
        at += consumed;
    }
}

fn pad(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

/// An attribute, padded to 4 bytes.
pub(crate) fn attr(ty: u16, value: &[u8]) -> Vec<u8> {
    let Ok(len) = u16::try_from(value.len() + 4) else {
        panic!("harness: an attribute of {} bytes", value.len());
    };
    let mut v = len.to_ne_bytes().to_vec();
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(value);
    pad(&mut v);
    v
}

/// A string attribute: the bytes and a NUL.
pub(crate) fn str_attr(ty: u16, s: &[u8]) -> Vec<u8> {
    let mut v = s.to_vec();
    v.push(0);
    attr(ty, &v)
}

pub(crate) fn be32_attr(ty: u16, n: u32) -> Vec<u8> {
    attr(ty, &n.to_be_bytes())
}

/// A nested attribute holding `children`.
pub(crate) fn nested(ty: u16, children: &[Vec<u8>]) -> Vec<u8> {
    attr(ty | NESTED, &children.concat())
}

/// A message with `nlmsg_pid` 0, padded to 4 bytes.
pub(crate) fn msg(ty: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let Ok(len) = u32::try_from(HDR_LEN + body.len()) else {
        panic!("harness: a message of {} bytes", body.len());
    };
    let mut v = len.to_ne_bytes().to_vec();
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(&flags.to_ne_bytes());
    v.extend_from_slice(&seq.to_ne_bytes());
    v.extend_from_slice(&0u32.to_ne_bytes());
    v.extend_from_slice(body);
    pad(&mut v);
    v
}

/// An nf_tables message: `nfgenmsg` (version 0, res_id 0) and attributes.
/// The sequence number is 0.
pub(crate) fn nf_msg(m: u16, flags: u16, family: u8, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![family, 0, 0, 0];
    body.extend_from_slice(&attributes.concat());
    msg(nft(m), flags, 0, &body)
}

/// An `NLMSG_ERROR`: the error and the header of the request it echoes.
pub(crate) fn error_msg(seq: u32, error: i32, echo_seq: u32) -> Vec<u8> {
    let mut body = error.to_ne_bytes().to_vec();
    body.extend_from_slice(&msg(0, 0, echo_seq, &[]));
    msg(ERROR, 0, seq, &body)
}
