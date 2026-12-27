//! `Privileges`: what a service may hold at its start (ADR 0005 D7 step 2 of
//! the Helper and of the Network Agent, "Public interfaces",
//! `surma-agent-core`, "The user and the groups", A27, and Test plan; spec
//! §9). The sets are bit masks by capability number; `CAP_NET_ADMIN` is 12.
//! Runs on any system.

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use surma_agent_core::Privileges;

const NET_ADMIN: u64 = 0x1000;

/// A capability set of `Privileges`, by name.
type Set = (&'static str, fn(&mut Privileges) -> &mut u64);

fn effective(p: &mut Privileges) -> &mut u64 {
    &mut p.effective
}

fn permitted(p: &mut Privileges) -> &mut u64 {
    &mut p.permitted
}

fn inheritable(p: &mut Privileges) -> &mut u64 {
    &mut p.inheritable
}

fn ambient(p: &mut Privileges) -> &mut u64 {
    &mut p.ambient
}

fn bounding(p: &mut Privileges) -> &mut u64 {
    &mut p.bounding
}

/// A Helper with exactly what D7 asks for.
fn helper() -> Privileges {
    Privileges {
        uid: 64998,
        euid: 64998,
        gid: 64998,
        egid: 64998,
        groups: vec![64998, 64997],
        no_new_privs: true,
        effective: NET_ADMIN,
        permitted: NET_ADMIN,
        inheritable: 0,
        ambient: 0,
        bounding: NET_ADMIN,
    }
}

/// A Network Agent with exactly what D7 asks for: all five sets empty.
fn agent() -> Privileges {
    Privileges {
        uid: 64999,
        euid: 64999,
        gid: 64999,
        egid: 64999,
        groups: vec![64999, 64997],
        no_new_privs: true,
        effective: 0,
        permitted: 0,
        inheritable: 0,
        ambient: 0,
        bounding: 0,
    }
}

/// Both of the Helper's checks refuse `p`.
fn assert_helper_refused(p: Privileges, what: &str) {
    assert!(!p.helper_start_ok(), "helper_start_ok, {what}: {p:?}");
    assert!(!p.helper_ok(), "helper_ok, {what}: {p:?}");
}

/// Each of the three checks, on its own correct base changed by `change`,
/// gives `accepted`.
fn assert_all_three(change: impl Fn(&mut Privileges), accepted: bool, what: &str) {
    let mut p = helper();
    change(&mut p);
    assert_eq!(
        p.helper_start_ok(),
        accepted,
        "helper_start_ok, {what}: {p:?}"
    );
    assert_eq!(p.helper_ok(), accepted, "helper_ok, {what}: {p:?}");

    let mut p = agent();
    change(&mut p);
    assert_eq!(p.agent_ok(), accepted, "agent_ok, {what}: {p:?}");
}

/// D7, "The user and the groups": the GID is not 0 and equals the effective
/// GID. There is one other group here, so that only the GID is wrong.
#[test]
fn a_wrong_group_id_is_refused() {
    assert_all_three(
        |p| {
            p.gid = 0;
            p.egid = 0;
            p.groups = vec![64997];
        },
        false,
        "GID 0",
    );
    assert_all_three(
        |p| {
            p.egid = 64996;
            p.groups = vec![64997];
        },
        false,
        "another effective GID",
    );
}

/// D7: group 0 is not among the supplementary groups.
#[test]
fn group_0_among_the_groups_is_refused() {
    assert_all_three(|p| p.groups = vec![p.gid, 0], false, "0 beside the own GID");
    assert_all_three(|p| p.groups = vec![0], false, "only 0");
}

/// D7: besides the own GID there is exactly one supplementary group.
#[test]
fn two_further_groups_are_refused() {
    assert_all_three(
        |p| p.groups = vec![p.gid, 64997, 64996],
        false,
        "two besides the own GID",
    );
    assert_all_three(
        |p| p.groups = vec![64997, 64996],
        false,
        "two, without the own GID",
    );
}

/// D7, "Why not none" (U17): without a second group a service does not know
/// which group `/etc/surma` must have.
#[test]
fn no_further_group_is_refused() {
    assert_all_three(|p| p.groups = vec![], false, "no groups");
    assert_all_three(|p| p.groups = vec![p.gid], false, "only the own GID");
    assert_all_three(|p| p.groups = vec![p.gid, p.gid], false, "[gid, gid]");
}

#[test]
fn exactly_one_further_group_is_accepted() {
    assert_all_three(|p| p.groups = vec![64997], true, "only one other");
    assert_all_three(|p| p.groups = vec![p.gid, 64997], true, "own, other");
    assert_all_three(|p| p.groups = vec![64997, p.gid], true, "other, own");
}

/// D7: a group that is in the list more than once counts once.
#[test]
fn a_repeated_group_counts_once() {
    assert_all_three(
        |p| p.groups = vec![64997, 64997, p.gid],
        true,
        "[64997, 64997, gid]",
    );
    assert_all_three(
        |p| p.groups = vec![64997, p.gid, 64997],
        true,
        "[64997, gid, 64997]",
    );
    assert_all_three(
        |p| p.groups = vec![p.gid, 64997, 64997],
        true,
        "[gid, 64997, 64997]",
    );
    assert_all_three(|p| p.groups = vec![64997, 64997], true, "[64997, 64997]");
    assert_all_three(
        |p| p.groups = vec![p.gid, p.gid, 64997],
        true,
        "[gid, gid, 64997]",
    );

    assert_all_three(
        |p| p.groups = vec![64997, 64997, 64996],
        false,
        "[64997, 64997, 64996]",
    );
    assert_all_three(
        |p| p.groups = vec![64997, 64996, 64997],
        false,
        "[64997, 64996, 64997]",
    );
    assert_all_three(
        |p| p.groups = vec![64996, 64997, 64997, p.gid],
        false,
        "[64996, 64997, 64997, gid]",
    );
    assert_all_three(
        |p| p.groups = vec![64997, 64997, 0],
        false,
        "[64997, 64997, 0]",
    );
}

/// "Public interfaces": the one supplementary group other than the GID,
/// however often it is listed; `None` if there is none or more than one. The
/// GID of `agent()` is 64999.
#[test]
fn shared_gid_is_the_one_other_group() {
    let cases: [(&[u32], Option<u32>); 9] = [
        (&[], None),
        (&[64999], None),
        (&[64999, 64999], None),
        (&[64997], Some(64997)),
        (&[64999, 64997], Some(64997)),
        (&[64997, 64999, 64997], Some(64997)),
        (&[64997, 64997], Some(64997)),
        (&[64997, 64996], None),
        (&[64999, 64997, 64996, 64997], None),
    ];
    for (groups, expected) in cases {
        let mut p = agent();
        p.groups = groups.to_vec();
        assert_eq!(p.shared_gid(), expected, "{groups:?}");
    }
}

#[test]
fn a_correct_helper() {
    let p = helper();
    assert!(p.helper_start_ok());
    assert!(p.helper_ok());
    assert!(!p.agent_ok());
}

#[test]
fn a_helper_with_a_wrong_user_or_without_no_new_privs() {
    let mut p = helper();
    p.uid = 0;
    p.euid = 0;
    assert_helper_refused(p, "root");

    let mut p = helper();
    p.euid = 64997;
    assert_helper_refused(p, "another effective UID");

    let mut p = helper();
    p.no_new_privs = false;
    assert_helper_refused(p, "without no_new_privs");
}

#[test]
fn a_helper_needs_exactly_net_admin_in_three_sets() {
    let sets: [Set; 3] = [
        ("effective", effective),
        ("permitted", permitted),
        ("bounding", bounding),
    ];
    for (name, set) in sets {
        for value in [0, 0x3000, 0x2000, NET_ADMIN | 1 << 63] {
            let mut p = helper();
            *set(&mut p) = value;
            assert_helper_refused(p, &format!("{name} = {value:#x}"));
        }
    }
}

/// `helper_start_ok` is asked before the two sets are cleared and ignores
/// them; `helper_ok` is asked after and wants them empty.
#[test]
fn inheritable_and_ambient_count_only_after_the_clearing() {
    let sets: [Set; 2] = [("inheritable", inheritable), ("ambient", ambient)];
    for (name, set) in sets {
        let mut p = helper();
        *set(&mut p) = NET_ADMIN;
        assert!(p.helper_start_ok(), "{name}: {p:?}");
        assert!(!p.helper_ok(), "{name}: {p:?}");
    }
}

#[test]
fn a_correct_agent() {
    let p = agent();
    assert!(p.agent_ok());
    assert!(!p.helper_start_ok());
    assert!(!p.helper_ok());
}

#[test]
fn an_agent_with_a_wrong_user_or_without_no_new_privs() {
    let mut p = agent();
    p.uid = 0;
    p.euid = 0;
    assert!(!p.agent_ok(), "root: {p:?}");

    let mut p = agent();
    p.euid = 64998;
    assert!(!p.agent_ok(), "another effective UID: {p:?}");

    let mut p = agent();
    p.no_new_privs = false;
    assert!(!p.agent_ok(), "without no_new_privs: {p:?}");
}

#[test]
fn an_agent_holds_nothing_in_any_set() {
    let sets: [Set; 5] = [
        ("effective", effective),
        ("permitted", permitted),
        ("inheritable", inheritable),
        ("ambient", ambient),
        ("bounding", bounding),
    ];
    for (name, set) in sets {
        for value in [NET_ADMIN, 0x3000, 0x2000, 1 << 63, NET_ADMIN | 1 << 63] {
            let mut p = agent();
            *set(&mut p) = value;
            assert!(!p.agent_ok(), "{name} = {value:#x}: {p:?}");
        }
    }
}
