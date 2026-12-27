//! The Firewall Helper's bootstrap inputs (ADR 0004 D4; ADR 0005 D2, D7
//! step 5, D8, U13; docs/linux-agent-security-spec.md §9 Helper inputs).
//!
//! The file checks are `surma-agent-io`'s. A directory is checked before
//! anything in it is opened.

use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use surma_agent_core as agent;
use surma_agent_io::{
    InputError, InputErrorKind, InputFile, Owners, Paths, check_directory, read_checked,
    read_host_id,
};
use surma_ipc::ruleset::PublicKey;

/// The limit of a key file: 64 hexadecimal digits and an LF.
const KEY_FILE_LIMIT: usize = 65;

/// Reads the helper's inputs in the order of ADR 0005 D7 step 5 and returns
/// the first failure: `/etc/surma`, `surma.conf`, `helper.conf` (missing
/// means the defaults), `failsafe.conf` (missing means no failsafe),
/// `ruleset-keys/` and its entries, then `identity/` and `host-id`. Of the
/// last two, a wrong owner, group or mode or denied access is an error; any
/// other failure only leaves no host ID (ADR 0005 D8). Only a `helper.conf`
/// that does not exist is missing; one that fails a check is an error, never
/// the defaults.
///
/// The `Option` is the reason when there is no host ID, and `None` exactly
/// when there is one. `paths.state_dir` and `owners.state_uid` are not used:
/// the helper reads nothing in `/var/lib/surma` (ADR 0005 D2).
pub fn read_helper_inputs(
    paths: &Paths,
    owners: &Owners,
) -> Result<(agent::HelperInputs, Option<InputError>), InputError> {
    let limit = agent::MAX_CONFIG_FILE;
    check_directory(&paths.config_dir, owners, InputFile::ConfigDir)?;

    let surma_conf = paths.config_dir.join("surma.conf");
    let text = read_checked(&surma_conf, owners, limit, InputFile::SurmaConf)?;
    let parsed = agent::parse_surma_conf(&text);
    let controller = parsed.map_err(at_parse(InputFile::SurmaConf))?;

    let helper_conf = paths.config_dir.join("helper.conf");
    let text = read_checked(&helper_conf, owners, limit, InputFile::HelperConf);
    let helper = match text {
        Ok(text) => {
            let parsed = agent::parse_helper_conf(&text);
            Some(parsed.map_err(at_parse(InputFile::HelperConf))?)
        }
        Err(error) if error.kind == InputErrorKind::Missing => None,
        Err(error) => return Err(error),
    };

    let failsafe_conf = paths.config_dir.join("failsafe.conf");
    let text = read_checked(&failsafe_conf, owners, limit, InputFile::FailsafeConf);
    let failsafe = match text {
        Ok(text) => {
            let parsed = agent::parse_failsafe_conf(&text);
            Some(parsed.map_err(at_parse(InputFile::FailsafeConf))?)
        }
        Err(error) if error.kind == InputErrorKind::Missing => None,
        Err(error) => return Err(error),
    };

    let keys = read_keys(&paths.config_dir.join("ruleset-keys"), owners)?;
    let (host_id, reason) = match read_host_id(paths, owners) {
        Ok(id) => (Some(id), None),
        Err(error) if error.kind.is_access_fault() => return Err(error),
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

/// `ruleset-keys/`: 1 to `MAX_KEYS` entries, each a file `<id>.pub` holding
/// a key, sorted by ID (ADR 0004 D4).
fn read_keys(dir: &Path, owners: &Owners) -> Result<Vec<(u8, PublicKey)>, InputError> {
    check_directory(dir, owners, InputFile::KeysDir)?;
    let entries = std::fs::read_dir(dir).map_err(io_kind);
    let entries = entries.map_err(at(InputFile::KeysDir))?;
    let mut keys = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io_kind).map_err(at(InputFile::KeysDir))?;
        // Reading stops at the entry after the last allowed one.
        if keys.len() >= agent::MAX_KEYS {
            return Err(at(InputFile::KeysDir)(InputErrorKind::TooManyKeys));
        }
        let id = agent::parse_key_name(entry.file_name().as_bytes());
        let input = InputFile::Key(id);
        let bad_name = at(input)(InputErrorKind::BadKeyName);
        let id = id.ok_or(bad_name)?;
        let file_type = entry.file_type().map_err(io_kind);
        let file_type = file_type.map_err(at(input))?;
        if file_type.is_dir() {
            return Err(bad_name);
        }
        let text = read_checked(&entry.path(), owners, KEY_FILE_LIMIT, input)?;
        let bad_key = at(input)(InputErrorKind::BadKey);
        keys.push((id, agent::parse_key_file(&text).ok_or(bad_key)?));
    }
    if keys.is_empty() {
        return Err(at(InputFile::KeysDir)(InputErrorKind::NoKeys));
    }
    keys.sort_unstable_by_key(|(id, _)| *id);
    Ok(keys)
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
