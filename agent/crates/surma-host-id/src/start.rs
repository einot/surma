//! `run()` on Linux: the order of the steps and the log lines (ADR 0005 D7,
//! D8; docs/linux-agent-security-spec.md §9 Host ID, §36).

use surma_agent_core::{Exit, host_id_from_random};
use surma_agent_io::{InputError, InputErrorKind, InputFile, Paths, check_directory, log};

use crate::create::{HOST_ID, name_exists};
use crate::{Created, create};

/// The owner of `/etc/surma` and `identity`.
const ROOT: u32 = 0;

/// The errno of a directory that does not exist.
const ENOENT: u16 = 2;

/// `Ok`: the host ID was created or its name existed, and the line that says
/// so was written. `Err`: the exit, after the line of the failure. Neither the
/// ID nor a path is ever logged (ADR 0005 D7).
pub(crate) fn start() -> Result<(), Exit> {
    if std::env::args_os().nth(1).is_some() {
        return Err(Exit::Usage);
    }
    if let Err(errno) = surma_agent_io::disable_core_dumps() {
        log::failure("core_dumps_not_disabled", errno);
        return Err(Exit::Environment);
    }
    match ensure_host_id() {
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

/// Looks for the name first, and only if it is missing checks the directories,
/// draws the ID and creates the file (ADR 0005 D8). The error is the errno, or
/// 0 if there is none.
fn ensure_host_id() -> Result<Created, u16> {
    let config_dir = Paths::production().config_dir;
    let identity_dir = config_dir.join("identity");
    if name_exists(&identity_dir.join(HOST_ID)).map_err(io_errno)? {
        return Ok(Created::Existed);
    }
    check_directory(&config_dir, ROOT, InputFile::ConfigDir).map_err(input_errno)?;
    check_directory(&identity_dir, ROOT, InputFile::IdentityDir).map_err(input_errno)?;
    // Waits until the kernel's random generator is seeded.
    let id = host_id_from_random(surma_agent_io::random_bytes()?);
    create(&identity_dir, &id).map_err(io_errno)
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
