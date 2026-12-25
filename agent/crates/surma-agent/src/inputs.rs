//! The Network Agent's inputs and the saved ruleset (ADR 0004 D4; ADR 0005 D2,
//! D7, U13; docs/linux-agent-security-spec.md §9, §42 Reboots).
//!
//! The file checks are `surma-agent-io`'s. A directory is checked before
//! anything in it is opened.

use surma_agent_core as agent;
use surma_agent_io::{
    InputError, InputErrorKind, InputFile, Owners, Paths, check_directory, read_checked,
};

/// What the Network Agent reads at its start (ADR 0005 D7 step 3).
#[derive(Debug, PartialEq, Eq)]
pub struct AgentInputs {
    pub controller: agent::ControllerConfig,
    /// `Err`: why `agent.conf` is unusable. The Network Agent then restores
    /// the rules and does not contact the controller (ADR 0005 D7).
    pub settings: Result<agent::AgentConfig, InputError>,
}

/// Checks `/etc/surma` and reads `surma.conf`, whose failures are the error,
/// then `agent.conf` with [`read_agent_conf`]. Opens no other file and logs
/// nothing (ADR 0005 D7 step 3).
pub fn read_agent_inputs(paths: &Paths, owners: &Owners) -> Result<AgentInputs, InputError> {
    check_directory(&paths.config_dir, owners.config_uid, InputFile::ConfigDir)?;
    let path = paths.config_dir.join("surma.conf");
    let input = InputFile::SurmaConf;
    let text = read_checked(&path, owners.config_uid, agent::MAX_CONFIG_FILE, input)?;
    let controller = agent::parse_surma_conf(&text).map_err(at_parse(input))?;
    Ok(AgentInputs {
        controller,
        settings: read_agent_conf(paths, owners),
    })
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
/// `/var/lib/surma` included; otherwise `Present`. Called before every
/// connect (ADR 0005 D5, D7).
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
    match read_checked(&path, owners.state_uid, agent::MAX_SAVED_RULESET, input) {
        Ok(file) => match agent::SavedRuleset::new(file) {
            Some(saved) => (agent::Saved::Present(saved), None),
            None => {
                let kind = InputErrorKind::Malformed;
                (
                    agent::Saved::Invalid,
                    Some(InputError { file: input, kind }),
                )
            }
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

fn at_parse(file: InputFile) -> impl Fn(agent::ParseError) -> InputError {
    move |error| InputError {
        file,
        kind: InputErrorKind::Parse(error),
    }
}
