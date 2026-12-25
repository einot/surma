//! Creating `host-id` so that a crash leaves none or a complete one, and an
//! existing one is never replaced (ADR 0005 D8;
//! docs/linux-agent-security-spec.md §9 Host ID).

use std::fs::{OpenOptions, Permissions, TryLockError};
use std::io::{Error, ErrorKind, Result, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use surma_agent_core::host_id_text;
use surma_agent_io::open_for_reading;

/// The file's name in the `identity` directory.
pub(crate) const HOST_ID: &str = "host-id";
/// The name under which the file is written before it gets its own.
const TEMPORARY: &str = ".host-id.new";
/// Written by its owner, root, and read by the group `surma`.
const MODE: u32 = 0o640;
/// `EAGAIN`: another run holds the lock.
const EAGAIN: i32 = 11;

/// What [`create`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Created {
    /// The file was created with the given ID.
    New,
    /// The name existed, whatever it is. It was not changed.
    Existed,
}

/// Creates `host-id` in `identity_dir`, which the caller has checked, or finds
/// that the name exists (ADR 0005 D8).
///
/// Only one run at a time gets past the lock on the directory; another one
/// fails with `EAGAIN` and does not wait. After an error the temporary file
/// may stay, and the next run removes it.
pub fn create(identity_dir: &Path, id: &[u8; 16]) -> Result<Created> {
    // Held until the function returns.
    let directory = open_for_reading(identity_dir)?;
    match directory.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Err(Error::from_raw_os_error(EAGAIN)),
        Err(TryLockError::Error(error)) => return Err(error),
    }

    let host_id = identity_dir.join(HOST_ID);
    if name_exists(&host_id)? {
        return Ok(Created::Existed);
    }

    // A leftover is never opened: after a crash between the link and the
    // removal below it is a second name of a finished `host-id`.
    let temporary = identity_dir.join(TEMPORARY);
    match std::fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    write_new(&temporary, &host_id_text(id))?;

    // A link and not a rename, which would replace an existing file.
    match std::fs::hard_link(&temporary, &host_id) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            std::fs::remove_file(&temporary)?;
            return Ok(Created::Existed);
        }
        Err(error) => return Err(error),
    }
    std::fs::remove_file(&temporary)?;
    directory.sync_all()?;
    Ok(Created::New)
}

/// Whether the name exists, whatever it is; a symlink is not followed. Only
/// "not found" means that it does not.
pub(crate) fn name_exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Creates the file, which must not exist, and syncs its content and mode, so
/// that it is complete on disk before it gets its final name.
fn write_new(path: &Path, content: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(MODE);
    let mut file = options.open(path)?;
    file.write_all(content)?;
    // The umask may have removed bits at the creation.
    file.set_permissions(Permissions::from_mode(MODE))?;
    file.sync_all()
}
