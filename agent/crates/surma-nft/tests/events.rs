//! `classify_events`: what an nftables change notification tells the backend
//! (spec §42 "Changes by other tools"; ADR 0002 "Public API", assumption 23).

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
use surma_nft::{Events, classify_events};

fn events(surma: bool, foreign: bool, overrun: bool, generation: Option<u32>) -> Events {
    Events {
        surma_touched: surma,
        foreign_chains_touched: foreign,
        overrun,
        generation,
    }
}

fn quiet() -> Events {
    events(false, false, false, None)
}

fn classify(datagram: &[u8]) -> Events {
    let mut e = quiet();
    classify_events(datagram, &mut e);
    e
}

/// An nf_tables message about `table` (attribute 1).
fn about(msg: u16, family: u8, table: &str) -> Vec<u8> {
    nft_msg(msg, family, &[str_attr(1, table)])
}

fn newgen(id: u32) -> Vec<u8> {
    nft_msg(NEWGEN, 0, &[attr(1, &id.to_be_bytes())])
}

const EVERY_CHANGE: [u16; 10] = [
    NEWTABLE, DELTABLE, NEWCHAIN, DELCHAIN, NEWRULE, DELRULE, NEWSET, DELSET, NEWSETELEM,
    DELSETELEM,
];
const CHAIN_AND_TABLE: [u16; 4] = [NEWTABLE, DELTABLE, NEWCHAIN, DELCHAIN];
const WITHIN_A_TABLE: [u16; 6] = [NEWRULE, DELRULE, NEWSET, DELSET, NEWSETELEM, DELSETELEM];

#[test]
fn any_change_to_inet_surma_touches_surma_only() {
    for msg in EVERY_CHANGE {
        assert_eq!(
            classify(&about(msg, INET, "surma")),
            events(true, false, false, None),
            "message {msg}"
        );
    }
}

/// The same name in another family, or another name in `inet`, is another
/// table: chains and tables there are recounted.
#[test]
fn chain_and_table_changes_elsewhere_touch_foreign_chains() {
    for (family, table) in [
        (IP, "surma"),
        (IP6, "surma"),
        (INET, "filter"),
        (INET, "surma2"),
        (INET, "surm"),
        (INET, "SURMA"),
        (IP, "nat"),
        (IP6, "filter"),
    ] {
        for msg in CHAIN_AND_TABLE {
            assert_eq!(
                classify(&about(msg, family, table)),
                events(false, true, false, None),
                "message {msg} family {family} table {table}"
            );
        }
    }
}

#[test]
fn rule_and_set_changes_elsewhere_are_ignored() {
    for (family, table) in [(IP, "surma"), (IP6, "surma"), (INET, "filter")] {
        for msg in WITHIN_A_TABLE {
            assert_eq!(
                classify(&about(msg, family, table)),
                quiet(),
                "message {msg} family {family} table {table}"
            );
        }
    }
}

#[test]
fn newgen_reports_the_generation() {
    for id in [0, 1, 0x0102_0304, u32::MAX] {
        assert_eq!(classify(&newgen(id)), events(false, false, false, Some(id)));
    }
}

/// ADR 0002 assumption 33: an event carries the port ID and sequence number of
/// whichever process made the change.
#[test]
fn the_pid_and_seq_of_an_event_are_not_checked() {
    let mut payload = vec![INET, 0, 0, 0];
    payload.extend(str_attr(1, "surma"));
    let rule = nlmsg(nft_type(NEWRULE), 0, 77, 4242, &payload);
    assert_eq!(classify(&rule), classify(&about(NEWRULE, INET, "surma")));
    assert_eq!(classify(&rule), events(true, false, false, None));

    let mut payload = vec![0, 0, 0, 0];
    payload.extend(attr(1, &9u32.to_be_bytes()));
    let generation = nlmsg(nft_type(NEWGEN), 0, 77, 4242, &payload);
    assert_eq!(classify(&generation), classify(&newgen(9)));
    assert_eq!(classify(&generation), events(false, false, false, Some(9)));
}

#[test]
fn the_table_attribute_is_found_wherever_it_is_and_its_flags_are_masked() {
    let other = attr(2, &[1, 2, 3, 4, 5]);
    let later = nft_msg(NEWRULE, INET, &[other, str_attr(1, "surma")]);
    assert_eq!(classify(&later), events(true, false, false, None));

    for flags in [0x8000, 0x4000, 0xc000] {
        let flagged = nft_msg(NEWRULE, INET, &[str_attr(1 | flags, "surma")]);
        assert_eq!(
            classify(&flagged),
            events(true, false, false, None),
            "{flags:#x}"
        );
    }
}

#[test]
fn several_messages_in_one_datagram_are_all_classified() {
    let d = [
        about(DELRULE, INET, "surma"),
        about(NEWCHAIN, IP, "filter"),
        newgen(9),
    ]
    .concat();
    assert_eq!(classify(&d), events(true, true, false, Some(9)));
}

/// Fields are only ever set, so calls accumulate.
#[test]
fn calls_accumulate_and_never_clear() {
    let mut e = quiet();
    classify_events(&about(NEWRULE, INET, "surma"), &mut e);
    classify_events(&about(DELCHAIN, IP, "filter"), &mut e);
    assert_eq!(e, events(true, true, false, None));
    classify_events(&newgen(5), &mut e);
    classify_events(&about(NEWRULE, IP, "filter"), &mut e);
    assert_eq!(e, events(true, true, false, Some(5)));
    classify_events(&newgen(6), &mut e);
    assert_eq!(e, events(true, true, false, Some(6)));

    let mut all = events(true, true, true, Some(3));
    classify_events(&about(NEWRULE, IP, "filter"), &mut all);
    assert_eq!(all, events(true, true, true, Some(3)));
}

#[test]
fn a_datagram_that_cannot_be_parsed_sets_overrun() {
    let good = about(NEWRULE, INET, "surma");

    let mut too_long = good.clone();
    too_long[0] = 200;
    let mut too_small = good.clone();
    too_small[0] = 8;
    let mut zero_len = good.clone();
    zero_len[0] = 0;
    // No room for nfgenmsg.
    let no_nfgenmsg = nlmsg(nft_type(NEWRULE), 0, 1, 0, &[]);
    // An attribute longer than its message, and one shorter than its header.
    let mut long_attr = good.clone();
    long_attr[20] = 200;
    let mut short_attr = good.clone();
    short_attr[20] = 2;

    for bad in [
        vec![0; 8],
        good[..18].to_vec(),
        too_long,
        too_small,
        zero_len,
        no_nfgenmsg,
        long_attr,
        short_attr,
    ] {
        assert!(classify(&bad).overrun, "{bad:?}");
    }
}

#[test]
fn what_was_learned_before_an_unparseable_datagram_is_kept() {
    let mut e = quiet();
    classify_events(&about(NEWRULE, INET, "surma"), &mut e);
    classify_events(&[0; 8], &mut e);
    assert_eq!(e, events(true, false, true, None));
}
