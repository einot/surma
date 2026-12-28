//! The systemd units, the users and the runtime directory that Surma ships (ADR
//! 0005 D2, D3 and D7; spec §4, §39 and §40; issue #30): each packaged file is
//! exactly the pinned one. Runs on any system, but for the socket's path.

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use surma_agent_core::{BOOT_WAIT_DEFAULT, START_MARGIN, WATCHDOG_INTERVAL};

const TARGET: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/systemd/surma.target"
));
const SOCKET: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/systemd/surma-helper.socket"
));
const HELPER: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/systemd/surma-helper.service"
));
const AGENT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/systemd/surma-agent.service"
));
const HOST_ID: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/systemd/surma-host-id.service"
));
const SYSUSERS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/sysusers.d/surma.conf"
));
const TMPFILES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/tmpfiles.d/surma.conf"
));

const UNITS: [(&str, &str); 5] = [
    ("surma.target", TARGET),
    ("surma-helper.socket", SOCKET),
    ("surma-helper.service", HELPER),
    ("surma-agent.service", AGENT),
    ("surma-host-id.service", HOST_ID),
];

const SERVICES: [(&str, &str); 3] = [
    ("surma-helper.service", HELPER),
    ("surma-agent.service", AGENT),
    ("surma-host-id.service", HOST_ID),
];

// ---------------------------------------------------------------------------
// The pinned units

/// The list of spec §39 that all three services carry, in `[Service]`.
const SHARED: &[&str] = &[
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "RestrictSUIDSGID=yes",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "SystemCallArchitectures=native",
    "LimitCORE=0",
];

const TARGET_PINNED: &[&str] = &[
    "[Unit]",
    "Description=Surma",
    "DefaultDependencies=no",
    "Conflicts=shutdown.target",
    "Before=shutdown.target",
    "[Install]",
    "WantedBy=sysinit.target",
];

const SOCKET_PINNED: &[&str] = &[
    "[Unit]",
    "Description=Surma Firewall Helper socket",
    "DefaultDependencies=no",
    "PartOf=surma-helper.service",
    "After=systemd-sysusers.service",
    "Conflicts=shutdown.target",
    "Before=shutdown.target",
    "StartLimitIntervalSec=0",
    "[Socket]",
    "ListenSequentialPacket=/run/surma/helper.sock",
    "SocketUser=surma-agent",
    "SocketGroup=surma-agent",
    "SocketMode=0600",
    "DirectoryMode=0755",
    "Accept=no",
    "Backlog=8",
    "TriggerLimitIntervalSec=0",
];

/// What stands before the shared list.
const HELPER_HEAD: &[&str] = &[
    "[Unit]",
    "Description=Surma Firewall Helper",
    "DefaultDependencies=no",
    "PartOf=surma.target",
    "Wants=surma-helper.socket surma-host-id.service network-pre.target",
    "After=surma-helper.socket surma-host-id.service local-fs.target",
    "After=systemd-sysusers.service systemd-modules-load.service nftables.service",
    "Before=network-pre.target shutdown.target",
    "Conflicts=shutdown.target",
    "RequiresMountsFor=/etc/surma",
    "StartLimitIntervalSec=0",
    "[Service]",
    "Type=notify",
    "NotifyAccess=main",
    "ExecStart=/usr/lib/surma/surma-helper",
    "StandardInput=socket",
    "StandardOutput=journal",
    "StandardError=journal",
    "TimeoutStartSec=45s",
    "WatchdogSec=30s",
    "Restart=always",
    "RestartSec=5s",
    "KillMode=control-group",
    "User=surma-helper",
    "Group=surma-helper",
    "UMask=0077",
    "CapabilityBoundingSet=CAP_NET_ADMIN",
    "AmbientCapabilities=CAP_NET_ADMIN",
    "NoNewPrivileges=yes",
    "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
    "IPAddressDeny=any",
    "InaccessiblePaths=-/var/lib/surma",
    "ProtectProc=invisible",
    "ProcSubset=pid",
];

/// What stands after the shared list.
const HELPER_TAIL: &[&str] = &[
    "LimitNOFILE=64",
    "TasksMax=4",
    "[Install]",
    "WantedBy=surma.target",
];

const AGENT_HEAD: &[&str] = &[
    "[Unit]",
    "Description=Surma Network Agent",
    "DefaultDependencies=no",
    "PartOf=surma.target",
    "After=surma-helper.socket surma-host-id.service local-fs.target",
    "After=systemd-sysusers.service systemd-tmpfiles-setup.service",
    "Before=shutdown.target",
    "Conflicts=shutdown.target",
    "RequiresMountsFor=/etc/surma /var/lib/surma",
    "StartLimitIntervalSec=0",
    "[Service]",
    "Type=exec",
    "NotifyAccess=none",
    "ExecStart=/usr/lib/surma/surma-agent",
    "TimeoutStartSec=30s",
    "TemporaryFileSystem=/run:ro",
    "BindReadOnlyPaths=/run/surma",
    "Restart=always",
    "RestartSec=5s",
    "KillMode=control-group",
    "User=surma-agent",
    "Group=surma-agent",
    "UMask=0077",
    "StateDirectory=surma",
    "StateDirectoryMode=0700",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "NoNewPrivileges=yes",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
    "IPAddressDeny=any",
    "SocketBindDeny=any",
    "ProtectProc=invisible",
];

const AGENT_TAIL: &[&str] = &[
    "LimitNOFILE=64",
    "TasksMax=8",
    "[Install]",
    "WantedBy=surma.target",
];

/// The shared list ends this unit.
const HOST_ID_HEAD: &[&str] = &[
    "[Unit]",
    "Description=Create the Surma host ID (first start only)",
    "DefaultDependencies=no",
    "After=local-fs.target systemd-sysusers.service",
    "Before=surma-helper.service surma-agent.service shutdown.target",
    "Conflicts=shutdown.target",
    "RequiresMountsFor=/etc/surma /var/lib/surma",
    "ConditionPathExists=!/etc/surma/identity/host-id",
    "ConditionPathExists=/etc/surma/bootstrap-token",
    "ConditionDirectoryNotEmpty=!/var/lib/surma",
    "[Service]",
    "Type=oneshot",
    "ExecStart=/usr/lib/surma/surma-host-id",
    "TimeoutStartSec=30s",
    "User=root",
    "Group=surma",
    "UMask=0027",
    "CapabilityBoundingSet=",
    "NoNewPrivileges=yes",
    "ReadWritePaths=/etc/surma/identity",
    "InaccessiblePaths=-/etc/surma/bootstrap-token",
    "PrivateNetwork=yes",
    "RestrictAddressFamilies=none",
    "IPAddressDeny=any",
    "ProtectProc=invisible",
    "ProcSubset=pid",
    "SystemCallFilter=@system-service",
    "SystemCallFilter=~@network-io @aio kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo \
     pidfd_open pidfd_send_signal",
    "SystemCallErrorNumber=EPERM",
];

const SYSUSERS_PINNED: &[&str] = &[
    "g surma -",
    "u surma-agent - \"Surma Network Agent\"",
    "u surma-helper - \"Surma Firewall Helper\"",
    "m surma-agent surma",
    "m surma-helper surma",
];

const TMPFILES_PINNED: &[&str] = &["d /run/surma 0755 root root -"];

// ---------------------------------------------------------------------------
// Reading a unit

/// One `Key=value` line and the section it stands in.
#[derive(Debug, PartialEq, Eq)]
struct Setting {
    section: String,
    key: String,
    value: String,
}

fn is_name(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Refuses every control character but LF, tabs included, comments included.
/// systemd also ends a line at CR and NUL, so what follows one of them in a
/// comment here would be a live line there.
fn check_characters(text: &str) -> Result<(), String> {
    for (index, line) in text.split('\n').enumerate() {
        if line.chars().any(char::is_control) {
            let number = index + 1;
            return Err(format!("line {number}: control character: {line:?}"));
        }
    }
    Ok(())
}

/// A strict reader, narrower than systemd's: the whole text holds no control
/// character but LF; empty lines and lines that begin with `#` are skipped;
/// every other line is `[Section]` or `Key=value`, with no space before or
/// after it and no value that continues on the next line.
fn parse(text: &str) -> Result<Vec<Setting>, String> {
    check_characters(text)?;
    let mut section: Option<&str> = None;
    let mut settings = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        let number = index + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.trim() != line {
            return Err(format!("line {number}: space before or after: {line:?}"));
        }
        let header = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'));
        if let Some(name) = header
            && is_name(name)
        {
            section = Some(name);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {number}: not a setting: {line:?}"));
        };
        if !is_name(key) {
            return Err(format!("line {number}: not a setting: {line:?}"));
        }
        if value.ends_with('\\') {
            return Err(format!("line {number}: continued value: {line:?}"));
        }
        let Some(section) = section else {
            return Err(format!("line {number}: outside a section: {line:?}"));
        };
        settings.push(Setting {
            section: section.to_string(),
            key: key.to_string(),
            value: value.to_string(),
        });
    }
    Ok(settings)
}

fn read(file: &str, text: &str) -> Vec<Setting> {
    parse(text).unwrap_or_else(|error| panic!("{file}: {error}"))
}

/// The pinned lines of this test as settings.
fn pinned(lines: &[&str]) -> Vec<Setting> {
    let mut section = "";
    let mut settings = Vec::new();
    for line in lines {
        if line.starts_with('[') {
            section = line.trim_matches(['[', ']']);
            continue;
        }
        let (key, value) = line.split_once('=').expect("a pinned setting");
        settings.push(Setting {
            section: section.to_string(),
            key: key.to_string(),
            value: value.to_string(),
        });
    }
    settings
}

/// Fails with the file and the first difference.
fn check_unit(file: &str, text: &str, lines: &[&str]) {
    let found = read(file, text);
    let wanted = pinned(lines);
    for (index, (have, want)) in found.iter().zip(&wanted).enumerate() {
        assert_eq!(have, want, "{file}: first difference at setting {index}");
    }
    let common = found.len().min(wanted.len());
    let extra = found.get(common);
    let missing = wanted.get(common);
    assert!(
        extra.is_none() && missing.is_none(),
        "{file}: first difference at setting {common}: extra {extra:?}, missing {missing:?}"
    );
}

/// The value of a key that stands exactly once, in the given section.
fn value_of(file: &str, text: &str, section: &str, key: &str) -> String {
    let mut found: Vec<Setting> = read(file, text)
        .into_iter()
        .filter(|s| s.key == key)
        .collect();
    assert_eq!(found.len(), 1, "{file}: {key} stands once: {found:?}");
    let setting = found.remove(0);
    assert_eq!(setting.section, section, "{file}: section of {key}");
    setting.value
}

/// A time written as whole seconds with `s`, in milliseconds.
fn millis_of(value: &str) -> u64 {
    let seconds: u64 = value
        .strip_suffix('s')
        .and_then(|number| number.parse().ok())
        .unwrap_or_else(|| panic!("not whole seconds: {value:?}"));
    seconds * 1_000
}

/// The lines of a `sysusers.d` or `tmpfiles.d` file that say something.
fn statements(text: &str) -> Result<Vec<&str>, String> {
    check_characters(text)?;
    let lines = text
        .split('\n')
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    Ok(lines)
}

fn read_statements<'a>(file: &str, text: &'a str) -> Vec<&'a str> {
    statements(text).unwrap_or_else(|error| panic!("{file}: {error}"))
}

// ---------------------------------------------------------------------------
// The reader itself

#[test]
fn the_reader_takes_sections_and_settings() {
    let text = "# a comment\n\n[Unit]\nDescription=A b\n\n[Service]\n# another\n\
                Empty=\nCondition=!/a=b\n";
    let lines = [
        "[Unit]",
        "Description=A b",
        "[Service]",
        "Empty=",
        "Condition=!/a=b",
    ];
    assert_eq!(parse(text), Ok(pinned(&lines)));
}

#[test]
fn the_reader_refuses_what_it_must() {
    let cases = [
        ("[Unit]\nDescription\n", "not a setting"),
        ("[Unit]\n; a comment\n", "not a setting"),
        ("[Unit\n", "not a setting"),
        ("[]\n", "not a setting"),
        ("[Unit]\n=value\n", "not a setting"),
        ("[Unit]\nKey =value\n", "not a setting"),
        ("[Unit]\nKey=a \\\n", "continued value"),
        ("[Unit]\nKey=a\\\nb\n", "continued value"),
        ("[Unit]\n Key=value\n", "space before or after"),
        ("[Unit]\nKey=value \n", "space before or after"),
        ("[Unit]\n\tKey=value\n", "control character"),
        ("[Unit]\nKey=value\t\n", "control character"),
        ("[Unit] \n", "space before or after"),
        (" [Unit]\n", "space before or after"),
        ("[Unit]\n # indented\n", "space before or after"),
        ("[Unit]\n  \n", "space before or after"),
        ("[Unit]\r\nKey=value\r\n", "control character"),
        ("[Unit]\n# x\rNoNewPrivileges=no\n", "control character"),
        ("[Unit]\n# x\0NoNewPrivileges=no\n", "control character"),
        ("[Unit]\nKey=a\rb\n", "control character"),
        ("Key=value\n[Unit]\n", "outside a section"),
    ];
    for (text, reason) in cases {
        let error = parse(text).expect_err(text);
        assert!(error.contains(reason), "{text:?}: {error}");
    }
}

/// The reader of `sysusers.d` and `tmpfiles.d`.
#[test]
fn the_reader_of_statements_refuses_a_hidden_line() {
    let text = "# x\rd /etc/surma 0777 root root -\n";
    let error = statements(text).expect_err(text);
    assert!(error.contains("control character"), "{error}");
}

// ---------------------------------------------------------------------------
// 1. Each unit is the pinned one (ADR 0005 D3; spec §4, §39)

#[test]
fn surma_target_is_the_pinned_one() {
    check_unit("surma.target", TARGET, TARGET_PINNED);
}

#[test]
fn surma_helper_socket_is_the_pinned_one() {
    check_unit("surma-helper.socket", SOCKET, SOCKET_PINNED);
}

#[test]
fn surma_helper_service_is_the_pinned_one() {
    let lines = [HELPER_HEAD, SHARED, HELPER_TAIL].concat();
    check_unit("surma-helper.service", HELPER, &lines);
}

#[test]
fn surma_agent_service_is_the_pinned_one() {
    let lines = [AGENT_HEAD, SHARED, AGENT_TAIL].concat();
    check_unit("surma-agent.service", AGENT, &lines);
}

#[test]
fn surma_host_id_service_is_the_pinned_one() {
    let lines = [HOST_ID_HEAD, SHARED].concat();
    check_unit("surma-host-id.service", HOST_ID, &lines);
}

// ---------------------------------------------------------------------------
// 2. The shared list (spec §39)

#[test]
fn every_service_has_the_shared_list_once() {
    for (file, text) in SERVICES {
        for line in SHARED {
            let (key, value) = line.split_once('=').expect("a pinned setting");
            assert_eq!(value_of(file, text, "Service", key), value, "{file}: {key}");
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Settings that no unit, or not this unit, may have (ADR 0005 D3, D7)

fn check_absent(file: &str, text: &str, keys: &[&str]) {
    for setting in read(file, text) {
        assert!(
            !keys.contains(&setting.key.as_str()),
            "{file}: forbidden setting {setting:?}"
        );
    }
}

#[test]
fn no_unit_has_a_forbidden_setting() {
    let forbidden = [
        "RuntimeDirectory",
        "PrivatePIDs",
        "PrivateUsers",
        "Sockets",
        "OpenFile",
        "FileDescriptorStoreMax",
        "StopPropagatedFrom",
        "EnvironmentFile",
        "ExecStartPre",
        "ExecStartPost",
        "SupplementaryGroups",
    ];
    for (file, text) in UNITS {
        check_absent(file, text, &forbidden);
    }
}

/// `Restart=` does not cover a start that fails because of another unit:
/// systemd then gives the service up (ADR 0005 D3; spec §4, Restart policy).
#[test]
fn no_unit_requires_another_unit() {
    for (file, text) in UNITS {
        check_absent(file, text, &["Requires", "Requisite", "BindsTo"]);
    }
}

/// A network namespace of its own would take the host's firewall from the
/// Helper and the controller from the Network Agent (spec §39); no `MemoryMax=`
/// is set until the user has decided its value (spec §40; ADR 0005 O10).
#[test]
fn the_long_running_services_have_no_private_network_and_no_memory_limit() {
    let forbidden = ["PrivateNetwork", "MemoryMax"];
    check_absent("surma-helper.service", HELPER, &forbidden);
    check_absent("surma-agent.service", AGENT, &forbidden);
}

/// Starting the Network Agent must not start a Helper that was stopped on
/// purpose, and at boot each would wait for the other (ADR 0005 D3).
#[test]
fn the_network_agent_does_not_depend_on_the_helper_service() {
    check_absent("surma-agent.service", AGENT, &["Wants", "Requires"]);
    for setting in read("surma-agent.service", AGENT) {
        assert!(
            setting.key != "After" || !setting.value.contains("surma-helper.service"),
            "surma-agent.service: ordered after the Helper: {setting:?}"
        );
    }
}

#[test]
fn every_service_runs_one_program_of_surma() {
    for (file, text) in SERVICES {
        let program = value_of(file, text, "Service", "ExecStart");
        assert!(
            program.starts_with("/usr/lib/surma/"),
            "{file}: {program:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Values that must fit the code (ADR 0005 D4, D6)

#[test]
fn the_helper_start_timeout_is_the_boot_wait_and_the_margin() {
    let value = value_of("surma-helper.service", HELPER, "Service", "TimeoutStartSec");
    assert_eq!(millis_of(&value), BOOT_WAIT_DEFAULT.0 + START_MARGIN.0);
}

#[test]
fn the_helper_watchdog_is_three_intervals() {
    let value = value_of("surma-helper.service", HELPER, "Service", "WatchdogSec");
    assert_eq!(millis_of(&value), 3 * WATCHDOG_INTERVAL.0);
}

#[cfg(target_os = "linux")]
#[test]
fn the_socket_unit_listens_where_the_programs_look() {
    let path = value_of(
        "surma-helper.socket",
        SOCKET,
        "Socket",
        "ListenSequentialPacket",
    );
    assert_eq!(path, surma_helper::SOCKET_PATH);
}

// ---------------------------------------------------------------------------
// 5. Users and the runtime directory (ADR 0005 D2, D3)

#[test]
fn sysusers_creates_the_pinned_users_and_groups() {
    let found = read_statements("sysusers.d/surma.conf", SYSUSERS);
    assert_eq!(found, SYSUSERS_PINNED, "sysusers.d/surma.conf");
}

#[test]
fn tmpfiles_creates_the_runtime_directory_only() {
    let found = read_statements("tmpfiles.d/surma.conf", TMPFILES);
    assert_eq!(found, TMPFILES_PINNED, "tmpfiles.d/surma.conf");
}

/// Nothing may reset an owner or a mode below `/etc` (ADR 0005 U17, O9). `%E`
/// is systemd's specifier for `/etc`.
#[test]
fn tmpfiles_names_no_path_below_etc() {
    for line in read_statements("tmpfiles.d/surma.conf", TMPFILES) {
        assert!(
            !line.contains("/etc") && !line.contains("%E"),
            "tmpfiles.d/surma.conf: {line:?}"
        );
    }
}
