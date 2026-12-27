//! The judgement of a service's user, groups and capabilities at its start
//! (ADR 0005 D7; docs/linux-agent-security-spec.md §10, §13).
//! `surma-agent-io` reads them.

use alloc::vec::Vec;

/// The set `{CAP_NET_ADMIN}`: capability 12.
const NET_ADMIN_ONLY: u64 = 1 << 12;

/// What the I/O crate read of the calling thread (ADR 0005 D7). Each
/// capability set is a bit mask by capability number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Privileges {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    /// The supplementary groups, as the kernel gives them.
    pub groups: Vec<u32>,
    pub no_new_privs: bool,
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub ambient: u64,
    pub bounding: u64,
}

impl Privileges {
    /// Before the Helper clears its sets: the effective, permitted and
    /// bounding sets are exactly `{CAP_NET_ADMIN}`. The inheritable and
    /// ambient sets are ignored (ADR 0005 D7).
    pub fn helper_start_ok(&self) -> bool {
        self.user_ok()
            && self.effective == NET_ADMIN_ONLY
            && self.permitted == NET_ADMIN_ONLY
            && self.bounding == NET_ADMIN_ONLY
    }

    /// After the Helper has cleared its sets: the inheritable and ambient sets
    /// are empty as well (ADR 0005 D7).
    pub fn helper_ok(&self) -> bool {
        self.helper_start_ok() && self.inheritable == 0 && self.ambient == 0
    }

    /// The Network Agent: all five sets are empty (ADR 0005 D7).
    pub fn agent_ok(&self) -> bool {
        self.user_ok()
            && self.effective == 0
            && self.permitted == 0
            && self.inheritable == 0
            && self.ambient == 0
            && self.bounding == 0
    }

    /// The one supplementary group other than the GID, however often it is
    /// listed; `None` if there is none or more than one. The services take it
    /// as the group `surma` (ADR 0005 D2, D7).
    pub fn shared_gid(&self) -> Option<u32> {
        let mut others = self.groups.iter().filter(|group| **group != self.gid);
        let shared = *others.next()?;
        others.all(|group| *group == shared).then_some(shared)
    }

    /// What both services need: a UID and a GID that are not 0 and equal the
    /// effective ones, supplementary groups without group 0 and with exactly
    /// one group other than the GID, however often it is listed, and
    /// `no_new_privs` (ADR 0005 D7).
    ///
    /// The saved and filesystem IDs are not read, because `execve()` sets them
    /// to the effective ones (ADR 0005 D7).
    fn user_ok(&self) -> bool {
        self.uid != 0
            && self.uid == self.euid
            && self.gid != 0
            && self.gid == self.egid
            && !self.groups.contains(&0)
            && self.shared_gid().is_some()
            && self.no_new_privs
    }
}
