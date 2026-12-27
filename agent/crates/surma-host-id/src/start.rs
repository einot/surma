//! `run()` on Linux: the order of the steps and the log lines (ADR 0005 D7,
//! D8; docs/linux-agent-security-spec.md §9 Host ID, §36).

use std::path::Path;

use surma_agent_core::{Exit, host_id_from_random};
use surma_agent_io::{InputError, InputErrorKind, InputFile, Owners, Paths, check_directory, log};

use crate::create::{HOST_ID, name_exists};
use crate::{Created, create};

/// The owner of `/etc/surma` and `identity`.
const ROOT: u32 = 0;

/// The errno of a directory that does not exist.
const ENOENT: u16 = 2;

/// `Ok`: the host ID was created or its name existed, and the line that says
/// so was written. `Err`: the exit, after the line of the failure. The ID is
/// never logged (ADR 0005 D7).
pub(crate) fn start() -> Result<(), Exit> {
    if std::env::args_os().nth(1).is_some() {
        return Err(Exit::Usage);
    }
    if let Err(errno) = surma_agent_io::disable_core_dumps() {
        log::failure("core_dumps_not_disabled", errno);
        return Err(Exit::Environment);
    }
    // The GID is taken as that of `surma`: with root's, directories that are
    // right would be refused (ADR 0005 D7).
    let own_gid = surma_agent_io::own_gid();
    if own_gid == 0 {
        log::line(log::ERROR, format_args!("group_unexpected gid=0"));
        return Err(Exit::Environment);
    }
    match ensure_host_id(own_gid) {
        Ok(Created::New) => {
            log::line(log::NOTICE, format_args!("host_id_created"));
            Ok(())
        }
        Ok(Created::Existed) => {
            log::line(log::NOTICE, format_args!("host_id_exists"));
            Ok(())
        }
        Err(errno) => {
            log::failure("host_id_not_created", errno);
            Err(Exit::HostIdFailed)
        }
    }
}

/// Looks for the name first, and only if it does not exist checks the
/// directories, draws the ID and creates the file (ADR 0005 D8). The error is
/// the errno, or 0 if there is none.
///
/// If the look for the name failed, the directories are checked all the same,
/// so that the log can name the reason, and the errno is that of the look.
fn ensure_host_id(own_gid: u32) -> Result<Created, u16> {
    let config_dir = Paths::production().config_dir;
    let identity_dir = config_dir.join("identity");
    let found = name_exists(&identity_dir.join(HOST_ID)).map_err(io_errno);
    if found == Ok(true) {
        return Ok(Created::Existed);
    }
    let checked = check_directories(&config_dir, &identity_dir, own_gid);
    if let Err(error) = &checked {
        log::input_error(error);
    }
    found?;
    checked.map_err(input_errno)?;
    // Waits until the kernel's random generator is seeded.
    let id = host_id_from_random(surma_agent_io::random_bytes()?);
    create(&identity_dir, &id).map_err(io_errno)
}

/// Checks `/etc/surma`, then `identity`; the error is the first fault. Neither
/// check uses `state_uid` or `Owners::own_gid` (ADR 0005 D2, D8).
fn check_directories(
    config_dir: &Path,
    identity_dir: &Path,
    own_gid: u32,
) -> Result<(), InputError> {
    let owners = Owners {
        config_uid: ROOT,
        state_uid: ROOT,
        own_gid,
        shared_gid: own_gid,
    };
    check_directory(config_dir, &owners, InputFile::ConfigDir)?;
    check_directory(identity_dir, &owners, InputFile::IdentityDir)
}

/// The errno as a positive number, or 0 if there is none or it does not fit.
fn io_errno(error: std::io::Error) -> u16 {
    u16::try_from(error.raw_os_error().unwrap_or(0)).unwrap_or(0)
}

/// The errno of a refused directory; 0 if a check and not a call failed.
fn input_errno(error: InputError) -> u16 {
    match error.kind {
        InputErrorKind::Missing => ENOENT,
        InputErrorKind::Io { errno } => errno,
        _ => 0,
    }
}
