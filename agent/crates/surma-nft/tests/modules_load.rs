//! The modules-load tripwire (ADR 0004 D13; spec §25 Kernel features, §39): the
//! expressions and chain types of the startup probe's batch, mapped to kernel
//! modules, are exactly the module lines of the packaged
//! `modules-load.d/surma.conf`.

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

use std::collections::BTreeSet;

use common::*;
use surma_ipc::ruleset::DEFAULT_LIMITS;
use surma_nft::{
    ApplyFailure, Batch, Events, Kernel, NftBackend, Observed, QueryError, encode_batch,
};

const PACKAGED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/modules-load.d/surma.conf"
));

const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_CHAIN_TYPE: u16 = 7;

/// A kernel that keeps the probe's batch, encoded; every other call succeeds
/// over an absent table.
struct Fake {
    probed: Option<Vec<u8>>,
}

impl Kernel for Fake {
    fn generation(&mut self) -> Result<u32, QueryError> {
        Ok(1)
    }

    fn probe(&mut self, batch: &Batch<'_>) -> Result<(), ApplyFailure> {
        let mut out = Vec::new();
        encode_batch(batch, 1, &mut out)?;
        self.probed = Some(out);
        Ok(())
    }

    fn apply(&mut self, _batch: &Batch<'_>) -> Result<(), ApplyFailure> {
        Ok(())
    }

    fn read_table(&mut self, out: &mut Observed) -> Result<(), QueryError> {
        *out = Observed::new();
        Ok(())
    }

    fn foreign_base_chains(&mut self) -> Result<u16, QueryError> {
        Ok(0)
    }

    fn drain_events(&mut self) -> Result<Events, QueryError> {
        Ok(Events {
            surma_touched: false,
            foreign_chains_touched: false,
            overrun: false,
            generation: None,
        })
    }
}

fn name_of(payload: &[u8]) -> String {
    let end = payload
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(payload.len());
    String::from_utf8(payload[..end].to_vec()).unwrap()
}

/// Walks the messages as ADR 0004 D13 "Tripwire" says.
fn walk(batch: &[u8]) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut expressions = BTreeSet::new();
    let mut chain_types = BTreeSet::new();
    for m in messages(batch) {
        if m.ty >> 8 != 10 {
            continue;
        }
        let op = m.ty & 0xff;
        assert!(m.body.len() >= 4, "nfgenmsg");
        let list = attrs(&m.body[4..]);
        if op == NFT_MSG_NEWRULE {
            if let Some(exprs) = find(&list, NFTA_RULE_EXPRESSIONS) {
                for (ty, elem) in attrs(exprs) {
                    assert_eq!(ty, NFTA_LIST_ELEM);
                    let name =
                        find(&attrs(elem), NFTA_EXPR_NAME).expect("an expression has a name");
                    expressions.insert(name_of(name));
                }
            }
        } else if op == NFT_MSG_NEWCHAIN
            && let Some(t) = find(&list, NFTA_CHAIN_TYPE)
        {
            chain_types.insert(name_of(t));
        }
    }
    (expressions, chain_types)
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| (*s).to_string()).collect()
}

/// The pinned mapping of ADR 0004 D13.
fn modules_of(name: &str) -> &'static [&'static str] {
    match name {
        "meta" | "cmp" | "payload" | "bitwise" | "lookup" | "immediate" | "range" | "filter" => {
            &["nf_tables"]
        }
        "counter" => &["nft_counter"],
        "ct" => &["nft_ct"],
        "limit" => &["nft_limit"],
        "log" => &["nft_log", "nf_log_syslog"],
        "reject" => &["nft_reject_inet"],
        other => panic!("no module is pinned for {other}"),
    }
}

#[test]
fn probe_needs_exactly_the_packaged_modules() {
    let backend = NftBackend::new(host(), DEFAULT_LIMITS, Fake { probed: None }).unwrap();
    let batch = backend
        .kernel()
        .probed
        .clone()
        .expect("new calls probe once");
    let (expressions, chain_types) = walk(&batch);

    assert_eq!(
        expressions,
        set(&[
            "meta",
            "cmp",
            "payload",
            "bitwise",
            "lookup",
            "immediate",
            "range",
            "ct",
            "counter",
            "limit",
            "log",
            "reject",
        ])
    );
    assert_eq!(chain_types, set(&["filter"]));

    let mut needed: BTreeSet<String> = set(&["nfnetlink"]);
    for name in expressions.iter().chain(chain_types.iter()) {
        for module in modules_of(name) {
            needed.insert((*module).to_string());
        }
    }

    let lines: Vec<&str> = PACKAGED
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let listed: BTreeSet<String> = lines.iter().map(|l| (*l).to_string()).collect();
    assert_eq!(lines.len(), listed.len(), "duplicate lines: {lines:?}");
    assert_eq!(listed, needed);
}
