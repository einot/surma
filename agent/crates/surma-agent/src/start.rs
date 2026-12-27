//! `run()` on Linux: the Network Agent's start checks, inputs and watchdog, up
//! to [`crate::serve()`] (ADR 0005 D4, D6, D7;
//! docs/linux-agent-security-spec.md §4, §9, §12, §33, §35, §37).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use surma_agent_core::{Exit, Privileges};
use surma_agent_io::{Clock, Owners, Paths, SOCKET_PATH, log};

/// ADR 0005 D7 in order; returns the exit that ended the process. No
/// environment variable is read (spec §37).
pub(crate) fn start() -> Exit {
    let clock = Clock::new();

    // Step 1.
    if std::env::args_os().nth(1).is_some() {
        return Exit::Usage;
    }
    if let Err(errno) = surma_agent_io::disable_core_dumps() {
        log::failure("core_dumps_not_disabled", errno);
        return Exit::Environment;
    }

    // Step 2. No `SO_PEERCRED` may be read before the check of the PID
    // namespace (ADR 0005 D3).
    let own = match surma_agent_io::check_privileges(Privileges::agent_ok) {
        Ok(own) => own,
        Err(exit) => return exit,
    };
    if !surma_agent_io::parent_is_visible() {
        log::line(log::ERROR, format_args!("pid_namespace_unexpected"));
        return Exit::Environment;
    }

    // Step 3.
    let paths = Paths::production();
    let owners = Owners {
        config_uid: 0,
        state_uid: own.uid,
        own_gid: own.gid,
        shared_gid: own.shared_gid,
    };
    let inputs = match crate::read_agent_inputs(&paths, &owners) {
        Ok(inputs) => inputs,
        Err(error) => {
            log::input_error(&error);
            return Exit::Configuration;
        }
    };
    if let Err(error) = &inputs.settings {
        // The rules are restored all the same, also after wrong permissions:
        // at a boot nobody else offers the saved ruleset (ADR 0005 D7, U13,
        // U17).
        log::input_error(error);
        log::line(log::ERROR, format_args!("no_controller_contact"));
    }

    // Step 4. Landlock (#31) goes here, so that the thread inherits its rules.
    let beat = Arc::new(AtomicU32::new(0));
    if let Err(error) = crate::start_watchdog(Arc::clone(&beat), abort) {
        log::failure("watchdog_thread_failed", std_errno(&error));
        return Exit::IpcSetup;
    }
    // Seccomp (#32) goes here. Its filter must cover all threads
    // (`SECCOMP_FILTER_FLAG_TSYNC`, ADR 0005 D6).

    // Step 5.
    crate::serve(Path::new(SOCKET_PATH), 0, &paths, &owners, &beat, clock)
}

/// Ends the process with SIGABRT, as systemd's watchdog does. systemd starts
/// it again (ADR 0005 D6).
fn abort() {
    std::process::abort()
}

/// The errno as a positive number, or 0 if there is none or it does not fit.
fn std_errno(error: &std::io::Error) -> u16 {
    u16::try_from(error.raw_os_error().unwrap_or(0)).unwrap_or(0)
}
