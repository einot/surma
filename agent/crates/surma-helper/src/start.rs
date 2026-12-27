//! `run()` on Linux: the Firewall Helper's start checks and inputs, up to
//! [`crate::serve()`] (ADR 0005 D4, D7; docs/linux-agent-security-spec.md §4,
//! §9, §10, §13, §16, §35, §37).

use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use surma_agent_core as agent;
use surma_agent_core::{Exit, Privileges};
use surma_agent_io::{Clock, InputFile, Owners, Paths, log};

use crate::{Listener, SOCKET_PATH};

/// ADR 0005 D7 in order; returns the exit that ended the process.
pub(crate) fn start() -> Exit {
    // Before everything else: the boot wait limit counts from the start of
    // the process (ADR 0005 D6).
    let clock = Clock::new();

    // Step 1.
    if std::env::args_os().nth(1).is_some() {
        return Exit::Usage;
    }
    if let Err(errno) = surma_agent_io::disable_core_dumps() {
        log::failure("core_dumps_not_disabled", errno);
        return Exit::Environment;
    }

    // Step 2: the state systemd gave, then the state without the inheritable
    // and ambient sets (spec §10, §13).
    if let Err(exit) = surma_agent_io::check_privileges(Privileges::helper_start_ok) {
        return exit;
    }
    if let Err(errno) = surma_agent_io::clear_inheritable_and_ambient() {
        log::failure("privileges_not_cleared", errno);
        return Exit::Environment;
    }
    let own = match surma_agent_io::check_privileges(Privileges::helper_ok) {
        Ok(own) => own,
        Err(exit) => return exit,
    };
    if !surma_agent_io::parent_is_visible() {
        log::line(log::ERROR, format_args!("pid_namespace_unexpected"));
        return Exit::Environment;
    }

    // Step 3: NOTIFY_SOCKET is the only variable read (spec §37).
    let value = std::env::var_os("NOTIFY_SOCKET");
    let target = match agent::notify_target(value.as_deref().map(OsStrExt::as_bytes)) {
        Some(target) => target,
        None => {
            log::line(log::ERROR, format_args!("notify_socket_invalid"));
            return Exit::Environment;
        }
    };
    if target == agent::NotifyTarget::None {
        log::line(log::NOTICE, format_args!("notify_socket_unset"));
    }

    // Step 4: the listening socket, then its file, whose owner is the Network
    // Agent's UID (ADR 0005 D4).
    let listener = match Listener::from_stdin() {
        Ok(listener) => listener,
        Err(error) => {
            log::refusal("listener_unusable", &error);
            return Exit::IpcSetup;
        }
    };
    let agent_uid = match crate::socket_owner(Path::new(SOCKET_PATH), 0, own.uid) {
        Ok(uid) => uid,
        Err(error) => {
            log::refusal("socket_file_refused", &error);
            return Exit::IpcSetup;
        }
    };

    // Step 5. `state_uid` is not used by the helper.
    let paths = Paths::production();
    let owners = Owners {
        config_uid: 0,
        state_uid: agent_uid,
        own_gid: own.gid,
        shared_gid: own.shared_gid,
    };
    let (inputs, host_id_reason) = match crate::read_helper_inputs(&paths, &owners) {
        Ok(pair) => pair,
        Err(error) => {
            log::input_error(&error);
            return Exit::Configuration;
        }
    };
    if inputs.helper.is_none() {
        log::config_defaults(InputFile::HelperConf);
    }
    if let Some(reason) = host_id_reason {
        // Every ruleset is rejected until host-id is repaired and the helper
        // restarted (spec §9; ADR 0005 D8).
        log::unusable(log::ERROR, "host_id_unusable", &reason);
    }

    // Steps 6 and 8. Landlock (#31) and seccomp (#32), step 7, go before the
    // first accept: into `serve`, after it has opened its sockets and before
    // its loop.
    crate::serve(listener, agent_uid, inputs, &target, clock)
}
