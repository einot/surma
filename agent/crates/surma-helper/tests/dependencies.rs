//! The dependency tree of the privileged program in `agent/Cargo.lock` (ADR
//! 0005 D11 and "Test plan"). `Cargo.lock` lists a package's normal, build and
//! dev-dependencies together, and all three count. Runs on any system.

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

/// Every package that `surma-helper` may reach, itself included.
const ALLOWED: &[&str] = &[
    "bitflags",
    "block-buffer",
    "cfg-if",
    "cpufeatures",
    "crypto-common",
    "curve25519-dalek",
    "curve25519-dalek-derive",
    "digest",
    "ed25519",
    "ed25519-dalek",
    "errno",
    "fiat-crypto",
    "hybrid-array",
    "libc",
    "linux-raw-sys",
    "proc-macro2",
    "quote",
    "rustc_version",
    "rustix",
    "semver",
    "sha2",
    "signature",
    "subtle",
    "surma-agent-core",
    "surma-agent-io",
    "surma-helper",
    "surma-ipc",
    "surma-nft",
    "surma-nlsock",
    "surma-ruleset",
    "syn",
    "typenum",
    "unicode-ident",
    "windows-link",
    "windows-sys",
];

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
fn surma_helper_depends_only_on_the_listed_packages() {
    let reached = closure("surma-helper");
    // So that a broken search cannot pass.
    assert!(reached.contains("rustix"), "{reached:?}");
    assert!(reached.contains("ed25519-dalek"), "{reached:?}");

    let outside: Vec<&str> = reached
        .iter()
        .copied()
        .filter(|name| !ALLOWED.contains(name))
        .collect();
    assert!(
        outside.is_empty(),
        "surma-helper reaches packages outside the list: {outside:?}"
    );
}

#[test]
fn the_two_programs_do_not_depend_on_each_other() {
    assert!(!closure("surma-helper").contains("surma-agent"));
    assert!(!closure("surma-agent").contains("surma-helper"));
}
