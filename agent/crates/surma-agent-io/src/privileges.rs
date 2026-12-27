//! Reading, checking and reducing the privileges of the calling thread, and
//! disabling core dumps (ADR 0005 D7, D11;
//! docs/linux-agent-security-spec.md §10, §12, §13). `surma-agent-core` judges
//! what is read here.

use rustix::io::Errno;
use rustix::process::{
    DumpableBehavior, dumpable_behavior, getegid, geteuid, getgid, getgroups, getppid, getuid,
    set_dumpable_behavior,
};
use rustix::thread::{
    CapabilitySet, capabilities, capability_is_in_ambient_set, capability_is_in_bounding_set,
    clear_ambient_capability_set, no_new_privs, set_capabilities,
};
use surma_agent_core::{Exit, Privileges};

use crate::log;
use crate::sys::errno;

/// `EPERM`, for a process that is still dumpable (ADR 0005 D7).
const EPERM: u16 = 1;
/// The last capability of Linux 5.15, `CAP_CHECKPOINT_RESTORE`. Every
/// supported kernel knows the capabilities up to it.
const LAST_KNOWN_CAPABILITY: u32 = 40;
/// The highest number a 64-bit capability set can hold.
const MAX_CAPABILITY: u32 = 63;

/// The user, the groups, `no_new_privs` and the five capability sets of the
/// calling thread (ADR 0005 D7). The error is the errno.
pub fn privileges() -> Result<Privileges, u16> {
    let sets = capabilities(None).map_err(errno)?;
    let groups = getgroups().map_err(errno)?;
    Ok(Privileges {
        uid: getuid().as_raw(),
        euid: geteuid().as_raw(),
        gid: getgid().as_raw(),
        egid: getegid().as_raw(),
        groups: groups.iter().map(|group| group.as_raw()).collect(),
        no_new_privs: no_new_privs().map_err(errno)?,
        effective: sets.effective.bits(),
        permitted: sets.permitted.bits(),
        inheritable: sets.inheritable.bits(),
        ambient: query_set(capability_is_in_ambient_set)?,
        bounding: query_set(capability_is_in_bounding_set)?,
    })
}

/// The real GID of the process.
pub fn own_gid() -> u32 {
    getgid().as_raw()
}

/// The IDs of a service whose privileges passed their check (ADR 0005 D7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceIds {
    pub uid: u32,
    pub gid: u32,
    /// The one other group, taken as `surma` (ADR 0005 D2, D7).
    pub shared_gid: u32,
}

/// Reads the privileges and judges them with `ok`, which is one of the methods
/// of [`Privileges`]; returns the IDs. A failure is logged and is
/// [`Exit::Environment`], also if `ok` is satisfied but there is no
/// [`Privileges::shared_gid`] (ADR 0005 D7 step 2; spec §10, §12, §13).
pub fn check_privileges(ok: fn(&Privileges) -> bool) -> Result<ServiceIds, Exit> {
    let found = match privileges() {
        Ok(found) => found,
        Err(errno) => {
            log::failure("privileges_unreadable", errno);
            return Err(Exit::Environment);
        }
    };
    match found.shared_gid() {
        Some(shared_gid) if ok(&found) => Ok(ServiceIds {
            uid: found.uid,
            gid: found.gid,
            shared_gid,
        }),
        _ => {
            log_unexpected(&found);
            Err(Exit::Environment)
        }
    }
}

/// The `privileges_unexpected` line: the groups as [`group_list`] gives them,
/// each capability set as 16 hexadecimal digits (ADR 0005 D7, Log lines).
fn log_unexpected(found: &Privileges) {
    log::line(
        log::ERROR,
        format_args!(
            "privileges_unexpected uid={} euid={} gid={} egid={} groups={} no_new_privs={} \
             effective={:016x} permitted={:016x} inheritable={:016x} ambient={:016x} \
             bounding={:016x}",
            found.uid,
            found.euid,
            found.gid,
            found.egid,
            group_list(&found.groups),
            u8::from(found.no_new_privs),
            found.effective,
            found.permitted,
            found.inheritable,
            found.ambient,
            found.bounding,
        ),
    );
}

/// Every group in decimal, in the order given, separated by commas, or `-` if
/// there is none (ADR 0005 D7, Log lines).
fn group_list(groups: &[u32]) -> String {
    if groups.is_empty() {
        return String::from("-");
    }
    let groups: Vec<String> = groups.iter().map(u32::to_string).collect();
    groups.join(",")
}

/// Whether the parent process has a PID in this process's PID namespace. In a
/// PID namespace of its own, a service could get PID 0 from `SO_PEERCRED`,
/// which rustix's `UCred` cannot hold (ADR 0005 D3, D7).
pub fn parent_is_visible() -> bool {
    getppid().is_some()
}

/// Clears the inheritable and ambient sets of the calling thread and changes
/// no other set (ADR 0005 D7). The error is the errno.
pub fn clear_inheritable_and_ambient() -> Result<(), u16> {
    clear_ambient_capability_set().map_err(errno)?;
    let mut sets = capabilities(None).map_err(errno)?;
    sets.inheritable = CapabilitySet::empty();
    set_capabilities(None, sets).map_err(errno)
}

/// Makes the process non-dumpable and reads the setting back (ADR 0005 D7).
/// The error is the errno, or `EPERM` if the setting is another one
/// afterwards.
pub fn disable_core_dumps() -> Result<(), u16> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(errno)?;
    match dumpable_behavior() {
        Ok(DumpableBehavior::NotDumpable) => Ok(()),
        // rustix gives `ERANGE` for a value it does not know.
        Ok(_) | Err(Errno::RANGE) => Err(EPERM),
        Err(error) => Err(errno(error)),
    }
}

/// A set that the kernel tells only one capability at a time, as a bit mask.
/// `EINVAL` means that the kernel does not know the capability, and ends the
/// search, only above [`LAST_KNOWN_CAPABILITY`]. Any other failure is an
/// error, never "not in the set" (ADR 0005 D7).
fn query_set(contains: fn(CapabilitySet) -> rustix::io::Result<bool>) -> Result<u64, u16> {
    let mut set: u64 = 0;
    for number in 0..=MAX_CAPABILITY {
        let bit = 1u64.checked_shl(number).ok_or(errno(Errno::INVAL))?;
        match contains(CapabilitySet::from_bits_retain(bit)) {
            Ok(true) => set |= bit,
            Ok(false) => {}
            Err(Errno::INVAL) if number > LAST_KNOWN_CAPABILITY => break,
            Err(error) => return Err(errno(error)),
        }
    }
    Ok(set)
}
