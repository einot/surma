//! The bootstrap inputs and the saved ruleset: the file checks of ADR 0004
//! D4 (docs/linux-agent-security-spec.md §9 Helper inputs, §42 Reboots).
//!
//! Every directory and file is checked with `lstat`, then a file is opened
//! with [`OPEN_FLAGS`] and checked again with `fstat`, then read with a
//! bound. A directory is checked before anything in it is opened.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use surma_agent_core as agent;
use surma_ipc::ruleset::PublicKey;

/// D4 step 2: O_NONBLOCK (2048) | O_NOCTTY (256).
pub const OPEN_FLAGS: i32 = 2304;

/// Group- or world-writable (ADR 0004 D4 step 1).
const WRITABLE_BY_OTHERS: u32 = 0o022;
/// The limit of a key file: 64 hexadecimal digits and an LF.
const KEY_FILE_LIMIT: usize = 65;
/// The limit of `host-id`: 36 bytes of UUID text and an LF.
const HOST_ID_LIMIT: usize = 37;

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
/// service uid, `getuid()`, for `/var/lib/surma` (ADR 0004 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owners {
    pub config_uid: u32,
    pub state_uid: u32,
}

/// The input that failed (ADR 0004 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputFile {
    ConfigDir,
    AgentConf,
    FailsafeConf,
    KeysDir,
    Key,
    /// `/var/lib/surma` (ADR 0004 D4 Reasons, A45).
    StateDir,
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
            InputFile::AgentConf => "agent.conf",
            InputFile::FailsafeConf => "failsafe.conf",
            InputFile::KeysDir => "ruleset-keys",
            InputFile::Key => "ruleset-keys/entry",
            InputFile::StateDir => "state_dir",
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

/// The first failure of the helper's inputs (ADR 0004 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputError {
    pub file: InputFile,
    pub kind: InputErrorKind,
}

/// Reads the helper's inputs in the order of ADR 0004 D4 (A39) and returns
/// the first failure: `/etc/surma`, `agent.conf`, `failsafe.conf` (missing
/// means no failsafe), `ruleset-keys/` and its entries, then
/// `/var/lib/surma` and `host-id`, whose failures leave no host ID and are
/// never errors.
///
/// The `Option` is the reason when there is no host ID, and `None` exactly
/// when there is one (ADR 0004 D4 Reasons, A45): file `StateDir` with the
/// directory check's kind, `Missing` included; `HostId` with a file check's
/// kind; or `HostId` and `Malformed` for content `parse_host_id` refuses.
pub fn read_helper_inputs(
    paths: &Paths,
    owners: &Owners,
) -> Result<(agent::HelperInputs, Option<InputError>), InputError> {
    let config_uid = owners.config_uid;
    check_dir(&paths.config_dir, config_uid).map_err(at(InputFile::ConfigDir))?;

    let agent_conf = paths.config_dir.join("agent.conf");
    let text = read_file(&agent_conf, config_uid, agent::MAX_CONFIG_FILE);
    let text = text.map_err(at(InputFile::AgentConf))?;
    let parsed = agent::parse_agent_conf(&text);
    let controller = parsed.map_err(at_parse(InputFile::AgentConf))?;

    let failsafe_conf = paths.config_dir.join("failsafe.conf");
    let failsafe = match read_file(&failsafe_conf, config_uid, agent::MAX_CONFIG_FILE) {
        Ok(text) => {
            let parsed = agent::parse_failsafe_conf(&text);
            Some(parsed.map_err(at_parse(InputFile::FailsafeConf))?)
        }
        Err(InputErrorKind::Missing) => None,
        Err(kind) => return Err(at(InputFile::FailsafeConf)(kind)),
    };

    let keys = read_keys(&paths.config_dir.join("ruleset-keys"), config_uid)?;
    let (host_id, reason) = match read_host_id(paths, owners) {
        Ok(id) => (Some(id), None),
        Err(error) => (None, Some(error)),
    };
    let inputs = agent::HelperInputs {
        controller,
        failsafe,
        keys,
        host_id,
    };
    Ok((inputs, reason))
}

/// Reads `ruleset.bin` for the client (ADR 0004 D4): `Missing` if the file
/// does not exist; `Invalid` for every other failure, a failed check of
/// `/var/lib/surma` included; otherwise `Present`.
///
/// The `Option` is the reason for `Missing` and `Invalid`, and `None` for
/// `Present` (ADR 0004 D4 Reasons, A45): file `StateDir` with the directory
/// check's kind, `Missing` included; `SavedRuleset` with a file check's
/// kind, `Missing` for a file that does not exist; or `SavedRuleset` and
/// `Malformed` for content `SavedRuleset::new` refuses.
pub fn read_saved_ruleset(paths: &Paths, owners: &Owners) -> (agent::Saved, Option<InputError>) {
    if let Err(kind) = check_dir(&paths.state_dir, owners.state_uid) {
        return (agent::Saved::Invalid, Some(at(InputFile::StateDir)(kind)));
    }
    let path = paths.state_dir.join("ruleset.bin");
    let failed = at(InputFile::SavedRuleset);
    match read_file(&path, owners.state_uid, agent::MAX_SAVED_RULESET) {
        Ok(file) => match agent::SavedRuleset::new(file) {
            Some(saved) => (agent::Saved::Present(saved), None),
            None => (
                agent::Saved::Invalid,
                Some(failed(InputErrorKind::Malformed)),
            ),
        },
        Err(kind) => {
            let saved = match kind {
                InputErrorKind::Missing => agent::Saved::Missing,
                _ => agent::Saved::Invalid,
            };
            (saved, Some(failed(kind)))
        }
    }
}

/// D4 step 2: read-only, OPEN_FLAGS, close-on-exec.
pub fn open_for_reading(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_FLAGS)
        .open(path)
}

/// `ruleset-keys/`: 1 to `MAX_KEYS` entries, each a file `<id>.pub` holding
/// a key, sorted by ID (ADR 0004 D4).
fn read_keys(dir: &Path, owner: u32) -> Result<Vec<(u8, PublicKey)>, InputError> {
    check_dir(dir, owner).map_err(at(InputFile::KeysDir))?;
    let entries = std::fs::read_dir(dir).map_err(io_kind);
    let entries = entries.map_err(at(InputFile::KeysDir))?;
    let mut keys = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io_kind).map_err(at(InputFile::KeysDir))?;
        // Reading stops at the entry after the last allowed one.
        if keys.len() >= agent::MAX_KEYS {
            return Err(at(InputFile::KeysDir)(InputErrorKind::TooManyKeys));
        }
        let bad_name = at(InputFile::Key)(InputErrorKind::BadKeyName);
        let name = entry.file_name();
        let id = agent::parse_key_name(name.as_bytes()).ok_or(bad_name)?;
        let file_type = entry.file_type().map_err(io_kind);
        let file_type = file_type.map_err(at(InputFile::Key))?;
        if file_type.is_dir() {
            return Err(bad_name);
        }
        let text = read_file(&entry.path(), owner, KEY_FILE_LIMIT);
        let text = text.map_err(at(InputFile::Key))?;
        let bad_key = at(InputFile::Key)(InputErrorKind::BadKey);
        keys.push((id, agent::parse_key_file(&text).ok_or(bad_key)?));
    }
    if keys.is_empty() {
        return Err(at(InputFile::KeysDir)(InputErrorKind::NoKeys));
    }
    keys.sort_unstable_by_key(|(id, _)| *id);
    Ok(keys)
}

/// `/var/lib/surma/host-id`, or why it is unusable (ADR 0004 D4, D4
/// Reasons, A45).
fn read_host_id(paths: &Paths, owners: &Owners) -> Result<[u8; 16], InputError> {
    check_dir(&paths.state_dir, owners.state_uid).map_err(at(InputFile::StateDir))?;
    let path = paths.state_dir.join("host-id");
    let text = read_file(&path, owners.state_uid, HOST_ID_LIMIT);
    let text = text.map_err(at(InputFile::HostId))?;
    let malformed = at(InputFile::HostId)(InputErrorKind::Malformed);
    agent::parse_host_id(&text).ok_or(malformed)
}

/// D4 step 1 for a directory.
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

/// D4 steps 1-3 for a file: `lstat`, the open with [`OPEN_FLAGS`] and
/// `fstat`, then a read of at most `limit + 1` bytes.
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

/// `Missing` for a path that does not exist; otherwise the errno.
fn io_kind(error: std::io::Error) -> InputErrorKind {
    if error.kind() == ErrorKind::NotFound {
        return InputErrorKind::Missing;
    }
    let raw = error.raw_os_error().unwrap_or(0);
    InputErrorKind::Io {
        errno: u16::try_from(raw).unwrap_or(0),
    }
}

fn at(file: InputFile) -> impl Fn(InputErrorKind) -> InputError {
    move |kind| InputError { file, kind }
}

fn at_parse(file: InputFile) -> impl Fn(agent::ParseError) -> InputError {
    move |error| InputError {
        file,
        kind: InputErrorKind::Parse(error),
    }
}
