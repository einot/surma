//! The dependency tree of the Network Agent in `agent/Cargo.lock` (ADR 0005
//! D11 and "Test plan"): neither `surma-helper`, which holds the only
//! `Notifier` (U11), nor `surma-nlsock`. `Cargo.lock` lists a package's
//! normal, build and dev-dependencies together, and all three count. Runs on
//! any system.

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};

const LOCK: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"));

/// Each package name with the names it depends on. Two versions of a name
/// share one entry, which holds the dependencies of both.
fn packages() -> BTreeMap<&'static str, BTreeSet<&'static str>> {
    let mut packages: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for block in LOCK.split("[[package]]").skip(1) {
        let name = block
            .lines()
            .find_map(|line| line.strip_prefix("name = \""))
            .and_then(|rest| rest.strip_suffix('"'))
            .expect("a package name");
        let dependencies = block
            .lines()
            .skip_while(|line| *line != "dependencies = [")
            .skip(1)
            .take_while(|line| *line != "]")
            .map(|line| {
                // An entry's first word is the package name; a version and a
                // source may follow it.
                let entry = line.trim().trim_end_matches(',').trim_matches('"');
                entry.split_whitespace().next().expect("a dependency name")
            });
        packages.entry(name).or_default().extend(dependencies);
    }
    packages
}

/// `root` and every package reached from it.
fn closure(root: &'static str) -> BTreeSet<&'static str> {
    let packages = packages();
    let mut reached = BTreeSet::new();
    let mut open = vec![root];
    while let Some(name) = open.pop() {
        if !reached.insert(name) {
            continue;
        }
        let dependencies = packages
            .get(name)
            .unwrap_or_else(|| panic!("no package {name} in Cargo.lock"));
        open.extend(dependencies.iter().copied());
    }
    reached
}

#[test]
fn surma_agent_reaches_neither_the_helper_nor_netlink() {
    let reached = closure("surma-agent");
    // So that a broken search cannot pass.
    assert!(reached.contains("rustix"), "{reached:?}");
    assert!(reached.contains("ed25519-dalek"), "{reached:?}");

    for forbidden in ["surma-helper", "surma-nlsock"] {
        assert!(
            !reached.contains(forbidden),
            "surma-agent reaches {forbidden}: {reached:?}"
        );
    }
}
