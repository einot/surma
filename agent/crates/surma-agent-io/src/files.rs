//! The file checks of ADR 0004 D4, and reading the host ID with them (ADR 0005
//! D8; docs/linux-agent-security-spec.md §9 Helper inputs, §42 Reboots).
//!
//! Every directory and file is checked with `lstat`, then a file is opened
//! with [`OPEN_FLAGS`] and checked again with `fstat`, then read with a
//! bound. The caller checks a directory before it opens anything in it.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use surma_agent_core as agent;

/// D4 step 2: O_NONBLOCK (2048) | O_NOCTTY (256).
pub const OPEN_FLAGS: i32 = 2304;

/// The largest `host-id`: 36 characters and an LF (ADR 0004 D4).
const HOST_ID_LIMIT: usize = 37;

/// Group- or world-writable (ADR 0004 D4 step 1).
const WRITABLE_BY_OTHERS: u32 = 0o022;

/// The two directories the inputs are in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl Paths {
    /// `/etc/surma` and `/var/lib/surma` (spec §9).
    pub fn production() -> Paths {
        Paths {
            config_dir: PathBuf::from("/etc/surma"),
            state_dir: PathBuf::from("/var/lib/surma"),
        }
    }
}

/// The owners the checks require: in production 0 for `/etc/surma` and the
/// service uid for `/var/lib/surma` (ADR 0004 D4). `state_uid` is `getuid()`
/// in the single process. The Helper passes the Network Agent's UID and does
/// not use it (ADR 0005 D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owners {
    pub config_uid: u32,
    pub state_uid: u32,
}

/// The input that failed (ADR 0004 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputFile {
    ConfigDir,
    /// `/etc/surma/surma.conf` (ADR 0005 D2, U13).
    SurmaConf,
    /// `/etc/surma/agent.conf` (ADR 0005 D2, U13).
    AgentConf,
    /// `/etc/surma/helper.conf` (ADR 0005 D2, U13).
    HelperConf,
    FailsafeConf,
    KeysDir,
    Key,
    /// `/var/lib/surma` (ADR 0004 D4 Reasons, A45).
    StateDir,
    /// `/etc/surma/identity` (ADR 0005 D2, D8).
    IdentityDir,
    /// `/etc/surma/identity/host-id` (ADR 0005 D2, D8); in the single process
    /// `/var/lib/surma/host-id` (ADR 0004 D4 Reasons, A45).
    HostId,
    /// `/var/lib/surma/ruleset.bin` (ADR 0004 D4 Reasons, A45).
    SavedRuleset,
}

impl InputFile {
    /// The fixed label logged for the input (ADR 0004 D10, A45).
    pub(crate) fn label(self) -> &'static str {
        match self {
            InputFile::ConfigDir => "config_dir",
            InputFile::SurmaConf => "surma.conf",
            InputFile::AgentConf => "agent.conf",
            InputFile::HelperConf => "helper.conf",
            InputFile::FailsafeConf => "failsafe.conf",
            InputFile::KeysDir => "ruleset-keys",
            InputFile::Key => "ruleset-keys/entry",
            InputFile::StateDir => "state_dir",
            InputFile::IdentityDir => "identity",
            InputFile::HostId => "host-id",
            InputFile::SavedRuleset => "ruleset.bin",
        }
    }
}

/// Why an input failed (ADR 0004 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputErrorKind {
    Missing,
    Symlink,
    NotRegular,
    NotDirectory,
    Owner,
    Mode,
    /// The opened file is not the one `lstat` saw, or not regular.
    Changed,
    TooLarge,
    Io {
        errno: u16,
    },
    Parse(agent::ParseError),
    NoKeys,
    TooManyKeys,
    BadKeyName,
    BadKey,
    /// `host-id` or `ruleset.bin` passed the file checks, but its content
    /// fails `parse_host_id` or `SavedRuleset::new` (ADR 0004 D4 Reasons,
    /// A45).
    Malformed,
}

impl InputErrorKind {
    /// `Missing` for a path that does not exist, otherwise `Io` with the
    /// errno.
    pub fn from_io(error: &std::io::Error) -> InputErrorKind {
        if error.kind() == ErrorKind::NotFound {
            return InputErrorKind::Missing;
        }
        let raw = error.raw_os_error().unwrap_or(0);
        InputErrorKind::Io {
            errno: u16::try_from(raw).unwrap_or(0),
        }
    }
}

/// The first failure in reading an input, and the input it concerns: one of
/// the helper's inputs, the Network Agent's `agent.conf`, or the client's
/// `ruleset.bin` (ADR 0004 D4; ADR 0005 D2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputError {
    pub file: InputFile,
    pub kind: InputErrorKind,
}

/// D4 step 2: read-only, OPEN_FLAGS, close-on-exec.
pub fn open_for_reading(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_FLAGS)
        .open(path)
}

/// D4 step 1 for a directory. `file` is what the error names.
pub fn check_directory(path: &Path, owner: u32, file: InputFile) -> Result<(), InputError> {
    check_dir(path, owner).map_err(|kind| InputError { file, kind })
}

/// D4 steps 1-3 for a file: `lstat`, the open with [`OPEN_FLAGS`] and
/// `fstat`, then a read of at most `limit + 1` bytes. More than `limit`
/// bytes are `TooLarge`. `file` is what the error names.
pub fn read_checked(
    path: &Path,
    owner: u32,
    limit: usize,
    file: InputFile,
) -> Result<Vec<u8>, InputError> {
    read_file(path, owner, limit).map_err(|kind| InputError { file, kind })
}

/// The host ID in `identity/host-id` below `Paths::config_dir`, which the
/// caller has checked, or why it is unusable. Both are owned by
/// `Owners::config_uid` (ADR 0005 D2, D8). Content that `parse_host_id`
/// refuses is `HostId` and `Malformed`.
pub fn read_host_id(paths: &Paths, owners: &Owners) -> Result<[u8; 16], InputError> {
    let owner = owners.config_uid;
    let dir = paths.config_dir.join("identity");
    check_directory(&dir, owner, InputFile::IdentityDir)?;
    let path = dir.join("host-id");
    let text = read_checked(&path, owner, HOST_ID_LIMIT, InputFile::HostId)?;
    agent::parse_host_id(&text).ok_or(InputError {
        file: InputFile::HostId,
        kind: InputErrorKind::Malformed,
    })
}

fn check_dir(path: &Path, owner: u32) -> Result<(), InputErrorKind> {
    let metadata = std::fs::symlink_metadata(path).map_err(io_kind)?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(InputErrorKind::Symlink);
    }
    if !file_type.is_dir() {
        return Err(InputErrorKind::NotDirectory);
    }
    check_owner_and_mode(&metadata, owner)
}

fn read_file(path: &Path, owner: u32, limit: usize) -> Result<Vec<u8>, InputErrorKind> {
    let before = std::fs::symlink_metadata(path).map_err(io_kind)?;
    let file_type = before.file_type();
    if file_type.is_symlink() {
        return Err(InputErrorKind::Symlink);
    }
    if !file_type.is_file() {
        return Err(InputErrorKind::NotRegular);
    }
    check_owner_and_mode(&before, owner)?;

    let file = open_for_reading(path).map_err(io_kind)?;
    let after = file.metadata().map_err(io_kind)?;
    let same = after.dev() == before.dev() && after.ino() == before.ino();
    if !same || !after.file_type().is_file() {
        return Err(InputErrorKind::Changed);
    }
    check_owner_and_mode(&after, owner)?;

    let limit = u64::try_from(limit).unwrap_or(u64::MAX);
    if after.len() > limit {
        return Err(InputErrorKind::TooLarge);
    }
    let mut data = Vec::new();
    let mut reader = file.take(limit.saturating_add(1));
    reader.read_to_end(&mut data).map_err(io_kind)?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > limit {
        return Err(InputErrorKind::TooLarge);
    }
    Ok(data)
}

/// The owner and the mode of D4 step 1.
fn check_owner_and_mode(metadata: &Metadata, owner: u32) -> Result<(), InputErrorKind> {
    if metadata.uid() != owner {
        return Err(InputErrorKind::Owner);
    }
    if metadata.mode() & WRITABLE_BY_OTHERS != 0 {
        return Err(InputErrorKind::Mode);
    }
    Ok(())
}

/// [`InputErrorKind::from_io`] in the form `map_err` takes.
fn io_kind(error: std::io::Error) -> InputErrorKind {
    InputErrorKind::from_io(&error)
}
