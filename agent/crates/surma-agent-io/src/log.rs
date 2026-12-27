//! Logging to stderr (ADR 0004 D10; docs/linux-agent-security-spec.md §36).
//!
//! One line per event, written with one `write_all`, beginning with an
//! sd-daemon(3) priority prefix. A line holds the event's name and fixed
//! labels and numbers only: never file contents, IPC payloads or environment
//! values.

use std::fmt;
use std::io::Write;

use surma_agent_core::Exit;

/// A fatal exit.
const FATAL: u8 = 2;
pub const ERROR: u8 = 3;
pub const WARNING: u8 = 4;
pub const NOTICE: u8 = 5;

/// Writes `<priority>` and the line. A failed write is ignored: there is
/// nowhere else to report it.
pub fn line(priority: u8, args: fmt::Arguments<'_>) {
    let text = format!("<{priority}>{args}\n");
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

/// The exit line, with the `Exit` name and code (ADR 0004 D10).
pub fn exit(exit: Exit) {
    let code = exit.code();
    line(FATAL, format_args!("exit name={exit:?} code={code}"));
}

/// A failed call: the event and the errno (ADR 0004 D10).
#[cfg(target_os = "linux")]
pub fn failure(event: &str, errno: u16) {
    line(ERROR, format_args!("{event} errno={errno}"));
}

/// A refusal: the event and its fixed kind, an enum of numbers and names
/// only (ADR 0004 D10).
#[cfg(target_os = "linux")]
pub fn refusal(event: &str, kind: &dyn fmt::Debug) {
    line(ERROR, format_args!("{event} kind={kind:?}"));
}

/// A failed bootstrap input: the file's label, the kind, the line and the
/// errno (ADR 0004 D10). For a wrong owner, group or mode in `/etc/surma`, the
/// `wrong_permissions` line comes directly before it (ADR 0005 D7).
#[cfg(target_os = "linux")]
pub fn input_error(error: &crate::InputError) {
    wrong_permissions(error);
    let file = error.file.label();
    let (kind, number, errno) = input_fields(error.kind);
    line(
        ERROR,
        format_args!("input_error file={file} kind={kind} line={number} errno={errno}"),
    );
}

/// The production path, what was found and what is required, for a wrong owner,
/// group or mode; nothing for any other kind, for an input without such a path
/// or without a required group (ADR 0005 D7, Log lines).
#[cfg(target_os = "linux")]
fn wrong_permissions(error: &crate::InputError) {
    use crate::InputErrorKind as Kind;
    let (Kind::Owner(wrong) | Kind::Group(wrong) | Kind::Mode(wrong)) = error.kind else {
        return;
    };
    let (Some(path), Some(expected_group)) = (error.file.config_path(), wrong.required.gid) else {
        return;
    };
    line(
        ERROR,
        format_args!(
            "wrong_permissions path={path} owner={} group={} mode={:04o} expected_owner={} \
             expected_group={expected_group} expected_mode={:04o}",
            wrong.found.uid,
            wrong.found.gid,
            wrong.found.mode,
            wrong.required.uid,
            wrong.required.max_mode,
        ),
    );
}

/// An optional configuration file is missing and its defaults apply
/// (ADR 0005 D2, U13).
#[cfg(target_os = "linux")]
pub fn config_defaults(file: crate::InputFile) {
    let file = file.label();
    line(NOTICE, format_args!("config_defaults file={file}"));
}

/// Why `host-id` or `ruleset.bin` is unusable, at the level `priority`: the
/// event, the file's label, the kind and the errno (ADR 0004 D4 Reasons,
/// D10, A45). The program goes on: the Helper calls this at its start, for
/// `host-id`, and the Network Agent before a connect, for the saved ruleset
/// (ADR 0005 D7). There is never a `wrong_permissions` line before it.
#[cfg(target_os = "linux")]
pub fn unusable(priority: u8, event: &str, error: &crate::InputError) {
    let file = error.file.label();
    let (kind, _, errno) = input_fields(error.kind);
    line(
        priority,
        format_args!("{event} file={file} kind={kind} errno={errno}"),
    );
}

/// The kind's name, the line of a parse error and the errno of an I/O
/// error, each 0 where it does not apply (ADR 0004 D10, A45).
#[cfg(target_os = "linux")]
fn input_fields(kind: crate::InputErrorKind) -> (&'static str, u32, u16) {
    use crate::InputErrorKind as Kind;
    match kind {
        Kind::Missing => ("missing", 0, 0),
        Kind::Symlink => ("symlink", 0, 0),
        Kind::NotRegular => ("not_regular", 0, 0),
        Kind::NotDirectory => ("not_directory", 0, 0),
        Kind::Owner(_) => ("owner", 0, 0),
        Kind::Group(_) => ("group", 0, 0),
        Kind::Mode(_) => ("mode", 0, 0),
        Kind::Changed => ("changed", 0, 0),
        Kind::TooLarge => ("too_large", 0, 0),
        Kind::Io { errno } => ("io", 0, errno),
        Kind::Parse(parse) => (parse_kind(parse.kind), parse.line, 0),
        Kind::NoKeys => ("no_keys", 0, 0),
        Kind::TooManyKeys => ("too_many_keys", 0, 0),
        Kind::BadKeyName => ("bad_key_name", 0, 0),
        Kind::BadKey => ("bad_key", 0, 0),
        Kind::Malformed => ("malformed", 0, 0),
    }
}

#[cfg(target_os = "linux")]
fn parse_kind(kind: surma_agent_core::ParseErrorKind) -> &'static str {
    use surma_agent_core::ParseErrorKind as Kind;
    match kind {
        Kind::TooLarge => "too_large",
        Kind::LineTooLong => "line_too_long",
        Kind::BadByte => "bad_byte",
        Kind::Syntax => "syntax",
        Kind::OutsideSection => "outside_section",
        Kind::DuplicateSection => "duplicate_section",
        Kind::DuplicateKey => "duplicate_key",
        Kind::UnknownSection => "unknown_section",
        Kind::UnknownKey => "unknown_key",
        Kind::MissingSection => "missing_section",
        Kind::MissingKey => "missing_key",
        Kind::BadAddress => "bad_address",
        Kind::TooManyAddresses => "too_many_addresses",
        Kind::BadPort => "bad_port",
        Kind::BadPrefix => "bad_prefix",
        Kind::TooManyPrefixes => "too_many_prefixes",
        Kind::BadBootWaitLimit => "bad_boot_wait_limit",
    }
}
