//! The file checks of ADR 0004 D4, with the owner, group and mode of ADR 0005
//! D2, and reading the host ID with them (ADR 0005 D8;
//! docs/linux-agent-security-spec.md §9 Owner, group and mode, Helper inputs,
//! §42 Reboots).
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

/// The bits of `st_mode` that are checked: the permissions with setuid, setgid
/// and sticky, without the file type (ADR 0005 D2).
const MODE_BITS: u32 = 0o7777;

/// `EACCES`: access denied.
const EACCES: u16 = 13;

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

/// The owners and groups the checks require (ADR 0004 D4; ADR 0005 D2).
/// `config_uid` owns `/etc/surma`, 0 in production, and `state_uid`
/// `/var/lib/surma`: the Network Agent's own UID. The Helper passes the
/// Network Agent's UID and does not use it.
///
/// `own_gid` is the service's own GID, and `shared_gid` that of `surma`, which
/// the service takes from its groups and never looks up (ADR 0005 D2, D7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owners {
    pub config_uid: u32,
    pub state_uid: u32,
    pub own_gid: u32,
    pub shared_gid: u32,
}

impl Owners {
    /// What `file` must have: in `/etc/surma` exactly the owner and group, and
    /// no bit beyond the mode, of ADR 0005 D2, and at least what the group
    /// needs. In `/var/lib/surma` the owner, and not writable by group or
    /// others.
    pub fn required(&self, file: InputFile) -> Required {
        let (uid, gid, max_mode, min_mode) = match file {
            InputFile::ConfigDir | InputFile::IdentityDir => {
                (self.config_uid, Some(self.shared_gid), 0o750, 0o010)
            }
            InputFile::SurmaConf | InputFile::HostId => {
                (self.config_uid, Some(self.shared_gid), 0o640, 0o040)
            }
            InputFile::KeysDir => (self.config_uid, Some(self.own_gid), 0o750, 0o050),
            InputFile::AgentConf
            | InputFile::HelperConf
            | InputFile::FailsafeConf
            | InputFile::Key(_) => (self.config_uid, Some(self.own_gid), 0o640, 0o040),
            InputFile::StateDir | InputFile::SavedRuleset => (self.state_uid, None, 0o7755, 0),
        };
        Required {
            uid,
            gid,
            max_mode,
            min_mode,
        }
    }
}

/// The owner, group and mode of a file or directory. `mode` is
/// `st_mode & 0o7777`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// What an input's [`Access`] must be (ADR 0005 D2). A `gid` of `None` is not
/// checked. Every bit of the mode must be in `max_mode`, and every bit of
/// `min_mode` must be in the mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Required {
    pub uid: u32,
    pub gid: Option<u32>,
    pub max_mode: u32,
    pub min_mode: u32,
}

/// A wrong owner, group or mode: what was found and what is required.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrongAccess {
    pub found: Access,
    pub required: Required,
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
    /// An entry of `/etc/surma/ruleset-keys`: the key's ID, or `None` if the
    /// entry's name is not a key name.
    Key(Option<u8>),
    /// `/var/lib/surma` (ADR 0004 D4 Reasons, A45).
    StateDir,
    /// `/etc/surma/identity` (ADR 0005 D2, D8).
    IdentityDir,
    /// `/etc/surma/identity/host-id` (ADR 0005 D2, D8).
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
            InputFile::Key(_) => "ruleset-keys/entry",
            InputFile::StateDir => "state_dir",
            InputFile::IdentityDir => "identity",
            InputFile::HostId => "host-id",
            InputFile::SavedRuleset => "ruleset.bin",
        }
    }

    /// The production path logged for an input in `/etc/surma`, never a name
    /// found on disk; `None` for any other input and for an entry of
    /// `ruleset-keys/` that has no key name (ADR 0005 D7, Log lines).
    pub(crate) fn config_path(self) -> Option<String> {
        let path = match self {
            InputFile::ConfigDir => "/etc/surma",
            InputFile::SurmaConf => "/etc/surma/surma.conf",
            InputFile::AgentConf => "/etc/surma/agent.conf",
            InputFile::HelperConf => "/etc/surma/helper.conf",
            InputFile::FailsafeConf => "/etc/surma/failsafe.conf",
            InputFile::KeysDir => "/etc/surma/ruleset-keys",
            InputFile::Key(Some(id)) => return Some(format!("/etc/surma/ruleset-keys/{id}.pub")),
            InputFile::IdentityDir => "/etc/surma/identity",
            InputFile::HostId => "/etc/surma/identity/host-id",
            InputFile::Key(None) | InputFile::StateDir | InputFile::SavedRuleset => return None,
        };
        Some(String::from(path))
    }
}

/// Why an input failed (ADR 0004 D4). `Owner`, `Group` and `Mode` are checked
/// in this order, and the first that is wrong is reported (ADR 0005 D7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputErrorKind {
    Missing,
    Symlink,
    NotRegular,
    NotDirectory,
    Owner(WrongAccess),
    Group(WrongAccess),
    Mode(WrongAccess),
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

    /// Whether the permissions are at fault: a wrong owner, group or mode, or
    /// access denied for another reason, which is `Io` with `EACCES`
    /// (ADR 0005 D7, D8).
    pub fn is_access_fault(&self) -> bool {
        matches!(
            self,
            InputErrorKind::Owner(_)
                | InputErrorKind::Group(_)
                | InputErrorKind::Mode(_)
                | InputErrorKind::Io { errno: EACCES }
        )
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

/// D4 step 1 for a directory, with what [`Owners::required`] gives for `file`,
/// which is also what the error names.
pub fn check_directory(path: &Path, owners: &Owners, file: InputFile) -> Result<(), InputError> {
    check_dir(path, owners.required(file)).map_err(|kind| InputError { file, kind })
}

/// D4 steps 1-3 for a file: `lstat`, the open with [`OPEN_FLAGS`] and
/// `fstat`, then a read of at most `limit + 1` bytes. More than `limit`
/// bytes are `TooLarge`. Both checks want what [`Owners::required`] gives for
/// `file`, which is also what the error names.
pub fn read_checked(
    path: &Path,
    owners: &Owners,
    limit: usize,
    file: InputFile,
) -> Result<Vec<u8>, InputError> {
    read_file(path, owners.required(file), limit).map_err(|kind| InputError { file, kind })
}

/// The host ID in `identity/host-id` below `Paths::config_dir`, which the
/// caller has checked, or why it is unusable. Both have the owner, group and
/// mode that [`Owners::required`] gives (ADR 0005 D2, D8). Content that
/// `parse_host_id` refuses is `HostId` and `Malformed`.
pub fn read_host_id(paths: &Paths, owners: &Owners) -> Result<[u8; 16], InputError> {
    let dir = paths.config_dir.join("identity");
    check_directory(&dir, owners, InputFile::IdentityDir)?;
    let path = dir.join("host-id");
    let text = read_checked(&path, owners, HOST_ID_LIMIT, InputFile::HostId)?;
    agent::parse_host_id(&text).ok_or(InputError {
        file: InputFile::HostId,
        kind: InputErrorKind::Malformed,
    })
}

fn check_dir(path: &Path, required: Required) -> Result<(), InputErrorKind> {
    let metadata = std::fs::symlink_metadata(path).map_err(io_kind)?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(InputErrorKind::Symlink);
    }
    if !file_type.is_dir() {
        return Err(InputErrorKind::NotDirectory);
    }
    check_access(&metadata, required)
}

fn read_file(path: &Path, required: Required, limit: usize) -> Result<Vec<u8>, InputErrorKind> {
    let before = std::fs::symlink_metadata(path).map_err(io_kind)?;
    let file_type = before.file_type();
    if file_type.is_symlink() {
        return Err(InputErrorKind::Symlink);
    }
    if !file_type.is_file() {
        return Err(InputErrorKind::NotRegular);
    }
    check_access(&before, required)?;

    let file = open_for_reading(path).map_err(io_kind)?;
    let after = file.metadata().map_err(io_kind)?;
    let same = after.dev() == before.dev() && after.ino() == before.ino();
    if !same || !after.file_type().is_file() {
        return Err(InputErrorKind::Changed);
    }
    check_access(&after, required)?;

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

/// The owner, the group and the mode, in this order (ADR 0005 D2, D7).
fn check_access(metadata: &Metadata, required: Required) -> Result<(), InputErrorKind> {
    let found = Access {
        uid: metadata.uid(),
        gid: metadata.gid(),
        mode: metadata.mode() & MODE_BITS,
    };
    let wrong = WrongAccess { found, required };
    if found.uid != required.uid {
        return Err(InputErrorKind::Owner(wrong));
    }
    if required.gid.is_some_and(|gid| gid != found.gid) {
        return Err(InputErrorKind::Group(wrong));
    }
    let excess = found.mode & !required.max_mode;
    let lacking = required.min_mode & !found.mode;
    if excess != 0 || lacking != 0 {
        return Err(InputErrorKind::Mode(wrong));
    }
    Ok(())
}

/// [`InputErrorKind::from_io`] in the form `map_err` takes.
fn io_kind(error: std::io::Error) -> InputErrorKind {
    InputErrorKind::from_io(&error)
}
