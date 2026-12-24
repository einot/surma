//! The bootstrap inputs and the saved ruleset (ADR 0004 D4; ADR 0005 D2, D7,
//! U13; docs/linux-agent-security-spec.md §9 Helper inputs, §42 Reboots).
//!
//! The file checks are `surma-agent-io`'s. A directory is checked before
//! anything in it is opened.

use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use surma_agent_core as agent;
use surma_agent_io::{
    InputError, InputErrorKind, InputFile, Owners, Paths, check_directory, read_checked,
};
use surma_ipc::ruleset::PublicKey;

/// The limit of a key file: 64 hexadecimal digits and an LF.
const KEY_FILE_LIMIT: usize = 65;
/// The limit of `host-id`: 36 bytes of UUID text and an LF.
const HOST_ID_LIMIT: usize = 37;

/// Reads the helper's inputs in the order of ADR 0004 D4 (A39) and ADR 0005
/// D2 and D7 (U13), and returns the first failure: `/etc/surma`,
/// `surma.conf`, `helper.conf` (missing means the defaults), `failsafe.conf`
/// (missing means no failsafe), `ruleset-keys/` and its entries, then
/// `/var/lib/surma` and `host-id`, whose failures leave no host ID and are
/// never errors. Only a `helper.conf` that does not exist is missing; one
/// that fails a check is an error, never the defaults.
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
    let limit = agent::MAX_CONFIG_FILE;
    check_directory(&paths.config_dir, config_uid, InputFile::ConfigDir)?;

    let surma_conf = paths.config_dir.join("surma.conf");
    let text = read_checked(&surma_conf, config_uid, limit, InputFile::SurmaConf)?;
    let parsed = agent::parse_surma_conf(&text);
    let controller = parsed.map_err(at_parse(InputFile::SurmaConf))?;

    let helper_conf = paths.config_dir.join("helper.conf");
    let text = read_checked(&helper_conf, config_uid, limit, InputFile::HelperConf);
    let helper = match text {
        Ok(text) => {
            let parsed = agent::parse_helper_conf(&text);
            Some(parsed.map_err(at_parse(InputFile::HelperConf))?)
        }
        Err(error) if error.kind == InputErrorKind::Missing => None,
        Err(error) => return Err(error),
    };

    let failsafe_conf = paths.config_dir.join("failsafe.conf");
    let text = read_checked(&failsafe_conf, config_uid, limit, InputFile::FailsafeConf);
    let failsafe = match text {
        Ok(text) => {
            let parsed = agent::parse_failsafe_conf(&text);
            Some(parsed.map_err(at_parse(InputFile::FailsafeConf))?)
        }
        Err(error) if error.kind == InputErrorKind::Missing => None,
        Err(error) => return Err(error),
    };

    let keys = read_keys(&paths.config_dir.join("ruleset-keys"), config_uid)?;
    let (host_id, reason) = match read_host_id(paths, owners) {
        Ok(id) => (Some(id), None),
        Err(error) => (None, Some(error)),
    };
    let inputs = agent::HelperInputs {
        controller,
        helper,
        failsafe,
        keys,
        host_id,
    };
    Ok((inputs, reason))
}

/// Reads the Network Agent's `agent.conf` (ADR 0005 D2, U13). The file is
/// required, so `Missing` is an error like any other. The caller has checked
/// `/etc/surma`; this function does not.
pub fn read_agent_conf(paths: &Paths, owners: &Owners) -> Result<agent::AgentConfig, InputError> {
    let path = paths.config_dir.join("agent.conf");
    let input = InputFile::AgentConf;
    let text = read_checked(&path, owners.config_uid, agent::MAX_CONFIG_FILE, input)?;
    agent::parse_agent_conf(&text).map_err(at_parse(input))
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
    let checked = check_directory(&paths.state_dir, owners.state_uid, InputFile::StateDir);
    if let Err(error) = checked {
        return (agent::Saved::Invalid, Some(error));
    }
    let path = paths.state_dir.join("ruleset.bin");
    let input = InputFile::SavedRuleset;
    let failed = at(input);
    match read_checked(&path, owners.state_uid, agent::MAX_SAVED_RULESET, input) {
        Ok(file) => match agent::SavedRuleset::new(file) {
            Some(saved) => (agent::Saved::Present(saved), None),
            None => (
                agent::Saved::Invalid,
                Some(failed(InputErrorKind::Malformed)),
            ),
        },
        Err(error) => {
            let saved = match error.kind {
                InputErrorKind::Missing => agent::Saved::Missing,
                _ => agent::Saved::Invalid,
            };
            (saved, Some(error))
        }
    }
}

/// `ruleset-keys/`: 1 to `MAX_KEYS` entries, each a file `<id>.pub` holding
/// a key, sorted by ID (ADR 0004 D4).
fn read_keys(dir: &Path, owner: u32) -> Result<Vec<(u8, PublicKey)>, InputError> {
    check_directory(dir, owner, InputFile::KeysDir)?;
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
        let text = read_checked(&entry.path(), owner, KEY_FILE_LIMIT, InputFile::Key)?;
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
    check_directory(&paths.state_dir, owners.state_uid, InputFile::StateDir)?;
    let path = paths.state_dir.join("host-id");
    let text = read_checked(&path, owners.state_uid, HOST_ID_LIMIT, InputFile::HostId)?;
    let malformed = at(InputFile::HostId)(InputErrorKind::Malformed);
    agent::parse_host_id(&text).ok_or(malformed)
}

/// [`InputErrorKind::from_io`] in the form `map_err` takes.
fn io_kind(error: std::io::Error) -> InputErrorKind {
    InputErrorKind::from_io(&error)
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
