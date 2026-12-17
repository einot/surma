//! Message builders and the worked examples of §24 (E1-E8), shared by the
//! `ipc_frame` setup and by the seeds.

use crate::spec::{
    OP_GET_STATUS, OP_HELLO, OP_PING, OP_SYNC_BEGIN, OP_SYNC_COMMIT, OP_SYNC_ELEMENT, OP_SYNC_RULE,
    OP_SYNC_SET, SZ_ELEMENT, SZ_RULE, SZ_RULESET_HEADER, SZ_SET,
};
use crate::vectors::{Vector, vectors};

/// The host ID of the session machine's configuration (§24 examples).
pub const HOST: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

/// The session ID S of the examples.
pub const SESSION: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

pub const ZERO_SESSION: [u8; 16] = [0; 16];

/// A request with every header field given.
pub fn raw_message(
    version: u8,
    op: u8,
    flags: [u8; 2],
    session: &[u8; 16],
    rid: u64,
    payload_len: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(30 + payload.len());
    m.push(version);
    m.push(op);
    m.extend_from_slice(&flags);
    m.extend_from_slice(session);
    m.extend_from_slice(&rid.to_le_bytes());
    m.extend_from_slice(&payload_len.to_le_bytes());
    m.extend_from_slice(payload);
    m
}

/// A well-formed request: version 1, no flags, the right `payload_len`.
pub fn message(op: u8, session: &[u8; 16], rid: u64, payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    raw_message(1, op, [0, 0], session, rid, len, payload)
}

pub fn hello(rid: u64) -> Vec<u8> {
    let mut p = vec![1, 0];
    p.extend_from_slice(&SESSION);
    message(OP_HELLO, &ZERO_SESSION, rid, &p)
}

pub fn ping(rid: u64) -> Vec<u8> {
    message(OP_PING, &SESSION, rid, &[])
}

pub fn get_status(rid: u64) -> Vec<u8> {
    message(OP_GET_STATUS, &SESSION, rid, &[])
}

pub fn failsafe(op: u8, rid: u64) -> Vec<u8> {
    message(op, &SESSION, rid, &[])
}

/// The vector `minimal` that the worked examples use.
pub fn minimal() -> &'static Vector {
    vectors().by_name("minimal")
}

/// A vector's records in wire order, each with its kind: 0 header, 1 set,
/// 2 element, 3 rule. `None` if the ruleset is not as long as its header
/// says.
pub fn records(v: &Vector) -> Option<Vec<(u8, &[u8])>> {
    let r = &v.ruleset;
    let h = r.get(..SZ_RULESET_HEADER)?;
    let ns = usize::from(u16::from_le_bytes([h[36], h[37]]));
    let ne = usize::try_from(u32::from_le_bytes([h[38], h[39], h[40], h[41]])).ok()?;
    let nr = usize::try_from(u32::from_le_bytes([h[42], h[43], h[44], h[45]])).ok()?;
    let total = SZ_RULESET_HEADER
        .checked_add(ns.checked_mul(SZ_SET)?)?
        .checked_add(ne.checked_mul(SZ_ELEMENT)?)?
        .checked_add(nr.checked_mul(SZ_RULE)?)?;
    if total != r.len() {
        return None;
    }
    let mut out = vec![(0, h)];
    let mut pos = SZ_RULESET_HEADER;
    for (n, size, kind) in [(ns, SZ_SET, 1), (ne, SZ_ELEMENT, 2), (nr, SZ_RULE, 3)] {
        for _ in 0..n {
            out.push((kind, r.get(pos..pos + size)?));
            pos += size;
        }
    }
    Some(out)
}

/// The staging messages of a vector's ruleset, from `SYNC_BEGIN` to
/// `SYNC_COMMIT`, with consecutive request IDs from `first_id`.
pub fn staging(v: &Vector, first_id: u64) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut id = first_id;
    for (kind, rec) in records(v)? {
        let op = match kind {
            0 => OP_SYNC_BEGIN,
            1 => OP_SYNC_SET,
            2 => OP_SYNC_ELEMENT,
            _ => OP_SYNC_RULE,
        };
        out.push(message(op, &SESSION, id, rec));
        id += 1;
    }
    out.push(message(OP_SYNC_COMMIT, &SESSION, id, &v.signature));
    Some(out)
}

/// E1-E8 of §24 (`n` is 1 to 8), over the vector `minimal`.
pub fn e(n: u64) -> Vec<u8> {
    let m = minimal();
    let r = &m.ruleset;
    let slice = |a: usize, b: usize| r.get(a..b).unwrap_or(&[]).to_vec();
    match n {
        1 => hello(1),
        2 => ping(2),
        3 => message(OP_SYNC_BEGIN, &SESSION, 3, &slice(0, 46)),
        4 => message(OP_SYNC_SET, &SESSION, 4, &slice(46, 81)),
        5 => message(OP_SYNC_ELEMENT, &SESSION, 5, &slice(81, 101)),
        6 => message(OP_SYNC_RULE, &SESSION, 6, &slice(101, 223)),
        7 => message(OP_SYNC_COMMIT, &SESSION, 7, &m.signature),
        8 => get_status(8),
        _ => panic!("harness: no example E{n}"),
    }
}

/// A frame of the `run_session` input layout.
pub fn frame(ctl: u8, event: Option<&[u8; 42]>, msg: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(3 + 42 + msg.len());
    f.push(if event.is_some() {
        ctl | 0x10
    } else {
        ctl & !0x10
    });
    if let Some(e) = event {
        f.extend_from_slice(e);
    }
    let len = u16::try_from(msg.len()).unwrap_or(u16::MAX);
    f.extend_from_slice(&len.to_le_bytes());
    f.extend_from_slice(msg);
    f
}

/// The 42-byte table event of a frame.
pub fn event(state: u8, generation: u64, digest: &[u8; 32], failsafe: u8) -> [u8; 42] {
    let mut e = [0u8; 42];
    e[0] = state;
    e[1..9].copy_from_slice(&generation.to_le_bytes());
    e[9..41].copy_from_slice(digest);
    e[41] = failsafe;
    e
}
