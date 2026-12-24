//! `privileges` and `clear_inheritable_and_ambient` against the kernel's own
//! account in `/proc/thread-self/status` (ADR 0005 D7 step 2 of the Helper,
//! "The user and the groups", "Public interfaces", `surma-agent-io`, and Test
//! plan). Both are of the calling thread. Also `parent_is_visible` (D7, "The
//! PID namespace").
//!
//! The ignored test needs `CAP_NET_ADMIN` (12) as an ambient capability, so
//! also an inheritable one. Run it as `docs/development.md`, Tier 2 tests,
//! does (see `HOW`).

#![cfg(target_os = "linux")]
#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::thread;
use std::time::{Duration, Instant};

use surma_agent_core::Privileges;
use surma_agent_io::{clear_inheritable_and_ambient, parent_is_visible, privileges};

const NET_ADMIN: u64 = 1 << 12;

const HOW: &str = "run with: sudo unshare -n -- setpriv --reuid=\"$(id -u)\" \
    --regid=\"$(id -g)\" --clear-groups --inh-caps=+net_admin --ambient-caps=+net_admin -- \
    env \"PATH=$PATH\" \"HOME=$HOME\" cargo test --locked --offline -p surma-agent-io \
    --test privileges -- --include-ignored";

/// The words after `<name>:` in a `status` file.
fn field<'a>(status: &'a str, name: &str) -> Vec<&'a str> {
    let prefix = format!("{name}:");
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {name} in status"));
    line.split_whitespace().collect()
}

/// The calling thread's privileges as `/proc` gives them.
fn from_status() -> Privileges {
    let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
    let set = |name: &str| u64::from_str_radix(field(&status, name)[0], 16).unwrap();
    // `Uid`: real, effective, saved, file system.
    let uids = field(&status, "Uid");
    // `Gid`: as `Uid`. `Groups`: may be empty.
    let gids = field(&status, "Gid");
    let groups: Vec<u32> = field(&status, "Groups")
        .iter()
        .map(|g| g.parse().unwrap())
        .collect();
    let no_new_privs = match field(&status, "NoNewPrivs")[0] {
        "0" => false,
        "1" => true,
        other => panic!("NoNewPrivs is {other:?}"),
    };
    Privileges {
        uid: uids[0].parse().unwrap(),
        euid: uids[1].parse().unwrap(),
        gid: gids[0].parse().unwrap(),
        egid: gids[1].parse().unwrap(),
        groups,
        no_new_privs,
        effective: set("CapEff"),
        permitted: set("CapPrm"),
        inheritable: set("CapInh"),
        ambient: set("CapAmb"),
        bounding: set("CapBnd"),
    }
}

/// Runs `body` in a thread of its own, with a limit, and passes on its panic.
fn in_own_thread(body: fn()) {
    let thread = thread::spawn(body);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !thread.is_finished() {
        assert!(Instant::now() < deadline, "the thread did not end in 30 s");
        thread::sleep(Duration::from_millis(10));
    }
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

#[test]
fn privileges_are_those_of_the_calling_thread() {
    assert_eq!(privileges(), Ok(from_status()));
}

/// The parent of the test process is in its PID namespace.
#[test]
fn the_parent_of_the_test_process_is_visible() {
    assert!(parent_is_visible());
}

#[test]
#[ignore = "Tier 2: Linux, CAP_NET_ADMIN as an ambient capability"]
fn clearing_empties_the_inheritable_and_ambient_sets() {
    // The sets belong to a thread.
    in_own_thread(|| {
        let before = from_status();
        assert!(
            before.ambient & NET_ADMIN != 0 && before.inheritable & NET_ADMIN != 0,
            "CAP_NET_ADMIN is not ambient and inheritable ({before:?}); {HOW}"
        );

        assert_eq!(clear_inheritable_and_ambient(), Ok(()));

        // Effective, permitted and bounding stay as they were.
        let want = Privileges {
            inheritable: 0,
            ambient: 0,
            ..before
        };
        assert_eq!(from_status(), want);
        assert_eq!(privileges(), Ok(want));
    });
}
