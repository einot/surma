//! The `saved_ruleset` target (ADR 0003 D4): `SavedRuleset` against the
//! rules of ADR 0004 D4 for the saved ruleset, a ruleset in its canonical
//! encoding followed by its signature
//! (docs/linux-agent-security-spec.md §19-§20).
//!
//! Input layout: empty data is an empty file. If byte 0 is even, the file is
//! the rest of the input. If it is odd, the file is built, so that a short
//! input reaches the largest one:
//!
//! - byte 1 (0 if absent) modulo 5, minus 2, is an offset;
//! - the next 46 bytes, padded with zeros, are the file's header;
//! - the rest is a pattern.
//!
//! The file is as long as the header's counts announce plus the offset, or
//! 110 bytes if they announce more than 863,342. Its byte at a position p
//! from 46 on is `pattern[(p - 46) % len]`, or 0 without a pattern, XOR the
//! low bytes of p, p >> 8 and p >> 16.
//!
//! Only the header and the length decide whether a file is accepted: bad
//! records and bad signatures are the helper's to refuse.

use surma_agent_core::SavedRuleset;
use surma_ipc::Operation;

use crate::agent_seeds::{AgentObserved, SavedSummary};
use crate::hex::to_hex;
use crate::order::{Counts, announced, header_rejection};
use crate::spec::{SPEC_LIMITS, SZ_ELEMENT, SZ_RULE, SZ_RULESET_HEADER, SZ_SET, check_tables};

/// The signature that ends the file, the payload of `SYNC_COMMIT` (§19).
const SZ_SIGNATURE: usize = 64;

/// The shortest file: a header and a signature.
const MIN_FILE: usize = 110;

/// The largest file, at the limits of §20.
const MAX_FILE: u64 = 863_342;

/// The length of a file with these counts.
fn announced_len(c: Counts) -> u64 {
    46 + 35 * u64::from(c.sets) + 20 * u64::from(c.elements) + 122 * u64::from(c.rules) + 64
}

/// The file built from what follows an odd byte 0.
fn build(rest: &[u8]) -> Vec<u8> {
    let (offset, rest) = match rest.split_first() {
        Some((b, rest)) => (usize::from(b % 5), rest),
        None => (0, rest),
    };
    let (given, pattern) = rest.split_at(rest.len().min(SZ_RULESET_HEADER));
    let mut file = given.to_vec();
    file.resize(SZ_RULESET_HEADER, 0);
    let len = match announced_len(announced(&file)) {
        // At least 110 bytes, so that subtracting 2 cannot underflow.
        n if n <= MAX_FILE => usize::try_from(n).unwrap_or(MIN_FILE) + offset - 2,
        _ => MIN_FILE,
    };
    let pattern: &[u8] = if pattern.is_empty() { &[0] } else { pattern };
    let body = (SZ_RULESET_HEADER..len).zip(pattern.iter().cycle());
    file.extend(body.map(|(p, x)| {
        let [a, b, c, ..] = p.to_le_bytes();
        x ^ a ^ b ^ c
    }));
    file
}

/// The counts of a file that must be accepted.
fn accepted(file: &[u8]) -> Option<Counts> {
    if file.len() < MIN_FILE || header_rejection(file).is_some() {
        return None;
    }
    let c = announced(file);
    let within = c.sets <= SPEC_LIMITS.max_sets
        && c.elements <= SPEC_LIMITS.max_set_elements
        && c.rules <= SPEC_LIMITS.max_rules;
    (within && u64::try_from(file.len()) == Ok(announced_len(c))).then_some(c)
}

fn count(n: u32) -> usize {
    match usize::try_from(n) {
        Ok(n) => n,
        Err(_) => panic!("harness: a count of {n} does not fit"),
    }
}

/// A message for an oracle: its operation and its payload as hex.
fn describe(m: Option<(Operation, &[u8])>) -> String {
    match m {
        Some((op, payload)) => format!("{op:?} {}", to_hex(payload)),
        None => "none".to_owned(),
    }
}

/// The oracles of an accepted file: the messages are the file's bytes, in
/// order and complete.
fn check_messages(data: &[u8], file: &[u8], c: Counts, saved: &SavedRuleset) -> SavedSummary {
    let mut generation = [0u8; 8];
    generation.copy_from_slice(&file[26..34]);
    let generation = u64::from_le_bytes(generation);
    oracle!(
        saved.generation() == generation,
        "generation() gave {}, the header says {generation}: {}",
        saved.generation(),
        to_hex(data)
    );
    let (sets, elements, rules) = (count(c.sets), count(c.elements), count(c.rules));
    let messages = sets + elements + rules + 2;
    oracle!(
        saved.message_count() == messages,
        "message_count() gave {}, the header says {messages}: {}",
        saved.message_count(),
        to_hex(data)
    );
    let mut summary = SavedSummary {
        generation: saved.generation(),
        messages: saved.message_count(),
        operations: [0; 5],
        bytes: 0,
    };
    let kinds = [
        (Operation::SyncBegin, SZ_RULESET_HEADER, 1),
        (Operation::SyncSet, SZ_SET, sets),
        (Operation::SyncElement, SZ_ELEMENT, elements),
        (Operation::SyncRule, SZ_RULE, rules),
        (Operation::SyncCommit, SZ_SIGNATURE, 1),
    ];
    let mut index = 0;
    let mut pos = 0;
    for (op, size, n) in kinds {
        for _ in 0..n {
            let got = saved.message(index);
            let want = file.get(pos..pos + size).map(|payload| (op, payload));
            oracle!(
                want.is_some() && got == want,
                "message({index}) gave {}, the file has {}: {}",
                describe(got),
                describe(want),
                to_hex(data)
            );
            if let Some((got_op, payload)) = got {
                // The operation is one of the five: it equals `op`.
                let tally = kinds.iter().position(|(o, _, _)| *o == got_op);
                if let Some(t) = tally.and_then(|i| summary.operations.get_mut(i)) {
                    *t += 1;
                }
                summary.bytes += payload.len();
            }
            index += 1;
            pos += size;
        }
    }
    oracle!(
        pos == file.len() && summary.bytes == file.len(),
        "the messages hold {} bytes of a file of {}: {}",
        summary.bytes,
        file.len(),
        to_hex(data)
    );
    for i in [messages, messages + 1, usize::MAX] {
        let got = saved.message(i);
        oracle!(
            got.is_none(),
            "message({i}) of {messages} gave {}: {}",
            describe(got),
            to_hex(data)
        );
    }
    summary
}

/// `saved_ruleset`: a file is accepted exactly when the rules say so, and an
/// accepted one gives its own bytes as messages. Returns what the crate gave,
/// for the corpus tool's check of a seed.
pub fn saved_ruleset(data: &[u8]) -> AgentObserved {
    check_tables();
    let file = match data.split_first() {
        Some((b, rest)) if b % 2 == 0 => rest.to_vec(),
        Some((_, rest)) => build(rest),
        None => Vec::new(),
    };
    let got = SavedRuleset::new(file.clone());
    let want = accepted(&file);
    oracle!(
        got.is_some() == want.is_some(),
        "SavedRuleset::new accepted a file of {} bytes: {}, the rules say {}: {}",
        file.len(),
        got.is_some(),
        want.is_some(),
        to_hex(data)
    );
    let summary = got
        .zip(want)
        .map(|(saved, c)| check_messages(data, &file, c, &saved));
    AgentObserved::Saved(summary)
}
