//! The bootstrap input parsers and `helper_config` (ADR 0004 D4 and D9; spec
//! §9, §25 failsafe prefixes; ARCHITECTURE.md §24.1, §25.1, §25.3).

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use surma_agent_core::{
    ControllerConfig, Exit, HelperInputs, ParseError, ParseErrorKind, helper_config,
    parse_agent_conf, parse_failsafe_conf, parse_host_id, parse_key_file, parse_key_name,
};
use surma_ipc::ruleset::{DEFAULT_LIMITS, Family, Limits, Prefix, PublicKey, verify_digest};
use surma_nft::ConfigError;

const MIN: &str = "[controller]\naddresses = 10.46.10.5, 2001:db8:46:10::5\n\
                   stream_port = 9443\nenrollment_port = 9444\n";

fn err(line: u32, kind: ParseErrorKind) -> ParseError {
    ParseError { line, kind }
}

fn agent(text: &str) -> Result<ControllerConfig, ParseError> {
    parse_agent_conf(text.as_bytes())
}

fn agent_error(text: &str) -> Option<ParseError> {
    agent(text).err()
}

/// A minimal `agent.conf`: the addresses on line 2, the ports on lines 3, 4.
fn conf(addresses: &str, stream: &str, enrollment: &str) -> String {
    format!(
        "[controller]\naddresses = {addresses}\nstream_port = {stream}\n\
         enrollment_port = {enrollment}\n"
    )
}

/// `MIN` plus comment lines of at most 1,024 bytes each, `total` bytes long.
fn padded(total: usize) -> String {
    let mut s = String::from(MIN);
    while s.len() < total {
        let chunk = (total - s.len()).min(1_025);
        if chunk == 1 {
            s.push('\n');
        } else {
            s.push('#');
            s.push_str(&"a".repeat(chunk - 2));
            s.push('\n');
        }
    }
    assert_eq!(s.len(), total);
    s
}

fn six() -> [u8; 16] {
    a6([0x2001, 0x0db8, 0x0046, 0x0010, 0, 0, 0, 5])
}

// ---------------------------------------------------------------------------
// agent.conf
// ---------------------------------------------------------------------------

#[test]
fn agent_conf_minimal() {
    let c = agent(MIN).unwrap();
    assert_eq!(c.addresses, [v4([10, 46, 10, 5]), v6(six())]);
    assert_eq!(c.stream_port, 9443);
    assert_eq!(c.enrollment_port, 9444);
}

/// ARCHITECTURE.md §25.1, every line.
#[test]
fn agent_conf_architecture_example() {
    let text = "\
# /etc/surma/agent.conf

[controller]
endpoint         = surma.example.com
stream_port      = 9443
enrollment_port  = 9444
# Addresses for the self-preservation rules and the
# unit's IPAddressAllow= list. Must cover every address
# the endpoint resolves to.
addresses        = 10.46.10.5, 10.46.10.6, 2001:db8:46:10::5
ca_cert          = /etc/surma/ca.pem

[bootstrap]
token_file       = /etc/surma/bootstrap-token

[security]
landlock_required = true    # refuse to start without Landlock

[timers]
heartbeat_interval    = 60      # seconds
status_poll_interval  = 30      # seconds (helper status, drift)
failsafe_timeout      = 0       # seconds, 0 = disabled
reconnect_max_backoff = 60      # seconds

[logging]
level       = info      # debug, info, warn, error
";
    let c = agent(text).unwrap();
    assert_eq!(
        c.addresses,
        [v4([10, 46, 10, 5]), v4([10, 46, 10, 6]), v6(six())]
    );
    assert_eq!((c.stream_port, c.enrollment_port), (9443, 9444));
}

#[test]
fn agent_conf_last_line_without_lf() {
    let text = MIN.strip_suffix('\n').unwrap();
    let c = agent(text).unwrap();
    assert_eq!(c.enrollment_port, 9444);
}

#[test]
fn agent_conf_comments_and_blank_lines() {
    let text = "# top\n\n \t \n[controller] # section\naddresses = 10.46.10.5 # one\n\
                \t# indented comment\nstream_port=9443\nenrollment_port\t=\t9444\t# end\n";
    let c = agent(text).unwrap();
    assert_eq!(c.addresses, [v4([10, 46, 10, 5])]);
    assert_eq!((c.stream_port, c.enrollment_port), (9443, 9444));
}

/// D4 Section: `[` name `]`, with optional spaces or tabs around it and
/// inside the brackets.
#[test]
fn agent_conf_section_header_whitespace() {
    let body = "addresses = 10.46.10.5\nstream_port = 9443\nenrollment_port = 9444\n";
    for header in [
        "[ controller ]",
        "[\tcontroller\t]",
        "[ \t controller \t ]",
        " [ controller ] ",
        "\t[\tcontroller\t]\t",
    ] {
        let text = format!("{header}\n{body}");
        let c = agent(&text).unwrap_or_else(|e| panic!("{header:?}: {e:?}"));
        assert_eq!(c.addresses, [v4([10, 46, 10, 5])], "{header:?}");
        assert_eq!((c.stream_port, c.enrollment_port), (9443, 9444));
    }
}

/// D4 Pair: the value is everything after the first `=`, so a later `=` is
/// part of the value, not a syntax error.
#[test]
fn agent_conf_value_holds_everything_after_the_first_equals() {
    // The value is refused for its content, on the right line, not as Syntax.
    assert_eq!(
        agent_error(&conf("10.46.10.5", "94=43", "9444")),
        Some(err(3, ParseErrorKind::BadPort))
    );
    assert_eq!(
        agent_error(&conf("10.46.10.5", "9443", "=9444")),
        Some(err(4, ParseErrorKind::BadPort))
    );
    assert_eq!(
        agent_error(&conf("10.46.10.5=1", "9443", "9444")),
        Some(err(2, ParseErrorKind::BadAddress))
    );

    // A key that is not interpreted takes any value.
    let text = format!("{MIN}endpoint = https://c.example/?a=b=c\n");
    assert!(agent(&text).is_ok());
}

#[test]
fn agent_conf_empty_value_of_an_uninterpreted_key() {
    let with_lf = format!("{MIN}endpoint =\n");
    assert!(agent(&with_lf).is_ok());
    let without_lf = format!("{MIN}endpoint =");
    assert!(agent(&without_lf).is_ok());
    let spaced = format!("{MIN}endpoint = \t\n");
    assert!(agent(&spaced).is_ok());
}

#[test]
fn agent_conf_size_limits() {
    assert!(agent(&padded(65_536)).is_ok());
    assert_eq!(
        agent_error(&padded(65_537)),
        Some(err(0, ParseErrorKind::TooLarge))
    );

    let long = format!("{MIN}#{}\n", "a".repeat(1_023));
    assert!(agent(&long).is_ok(), "a line of 1,024 bytes");
    let too_long = format!("{MIN}#{}\n", "a".repeat(1_024));
    assert_eq!(
        agent_error(&too_long),
        Some(err(5, ParseErrorKind::LineTooLong))
    );
}

#[test]
fn agent_conf_bad_bytes() {
    for byte in [0x0d_u8, 0x00, 0x7f, 0x80] {
        let mut text = b"# x".to_vec();
        text.push(byte);
        text.push(b'\n');
        text.extend_from_slice(MIN.as_bytes());
        assert_eq!(
            parse_agent_conf(&text).err(),
            Some(err(1, ParseErrorKind::BadByte)),
            "byte {byte:#x}"
        );
    }
}

#[test]
fn agent_conf_syntax() {
    for line in [
        "foo",
        "[Controller]",
        "[controller",
        "= 1",
        "Stream_port = 1",
    ] {
        let text = format!("[controller]\n{line}\n");
        assert_eq!(
            agent_error(&text),
            Some(err(2, ParseErrorKind::Syntax)),
            "{line:?}"
        );
    }
}

#[test]
fn agent_conf_structure() {
    assert_eq!(
        agent_error("stream_port = 1\n"),
        Some(err(1, ParseErrorKind::OutsideSection))
    );
    assert_eq!(
        agent_error(&format!("{MIN}[controller]\n")),
        Some(err(5, ParseErrorKind::DuplicateSection))
    );
    assert_eq!(
        agent_error("[controller]\naddresses = 10.0.0.1\naddresses = 10.0.0.1\n"),
        Some(err(3, ParseErrorKind::DuplicateKey))
    );
    assert_eq!(
        agent_error("[nosuch]\n"),
        Some(err(1, ParseErrorKind::UnknownSection))
    );
    assert_eq!(
        agent_error("[controller]\nnosuch = 1\n"),
        Some(err(2, ParseErrorKind::UnknownKey))
    );

    assert_eq!(
        agent_error("[logging]\nlevel = info\n"),
        Some(err(0, ParseErrorKind::MissingSection))
    );
    let missing = [
        "[controller]\nstream_port = 9443\nenrollment_port = 9444\n",
        "[controller]\naddresses = 10.0.0.1\nenrollment_port = 9444\n",
        "[controller]\naddresses = 10.0.0.1\nstream_port = 9443\n",
    ];
    for text in missing {
        assert_eq!(
            agent_error(text),
            Some(err(0, ParseErrorKind::MissingKey)),
            "{text:?}"
        );
    }
}

#[test]
fn agent_conf_first_error_wins() {
    // Two bad lines: the earlier is reported.
    let text = "[controller]\nfoo\nnosuch = 1\n";
    assert_eq!(agent_error(text), Some(err(2, ParseErrorKind::Syntax)));
    let text = "[controller]\nnosuch = 1\nfoo\n";
    assert_eq!(agent_error(text), Some(err(2, ParseErrorKind::UnknownKey)));

    // A bad line and a missing key: the bad line.
    let text = "[controller]\nnosuch = 1\nstream_port = 9443\nenrollment_port = 9444\n";
    assert_eq!(agent_error(text), Some(err(2, ParseErrorKind::UnknownKey)));
}

#[test]
fn agent_conf_addresses() {
    let list = |n: u8| -> String {
        let items: Vec<String> = (1..=n).map(|i| format!("10.0.0.{i}")).collect();
        items.join(", ")
    };
    let c = agent(&conf(&list(16), "1", "2")).unwrap();
    assert_eq!(c.addresses.len(), 16);
    assert_eq!(c.addresses[15], v4([10, 0, 0, 16]));
    assert_eq!(c.addresses[15].addr[4..], [0u8; 12]);
    assert_eq!(
        agent_error(&conf(&list(17), "1", "2")),
        Some(err(2, ParseErrorKind::TooManyAddresses))
    );

    let bad = [
        "",
        "10.0.0.1,",
        "0.0.0.0",
        "::",
        "255.255.255.255",
        "224.0.0.1",
        "239.255.255.255",
        "ff02::1",
        "::ffff:10.0.0.1",
        "::ffff:a00:1",
        "010.0.0.1",
        "fe80::1%eth0",
        "10.0.0.1/24",
        "host.example",
    ];
    for value in bad {
        assert_eq!(
            agent_error(&conf(value, "1", "2")),
            Some(err(2, ParseErrorKind::BadAddress)),
            "{value:?}"
        );
    }
}

#[test]
fn agent_conf_ports() {
    let c = agent(&conf("10.0.0.1", "1", "65535")).unwrap();
    assert_eq!((c.stream_port, c.enrollment_port), (1, 65535));
    let c = agent(&conf("10.0.0.1", "9443", "9443")).unwrap();
    assert_eq!((c.stream_port, c.enrollment_port), (9443, 9443));

    for value in ["0", "65536", "09443", "+1", "-1", "", "1e3"] {
        assert_eq!(
            agent_error(&conf("10.0.0.1", value, "2")),
            Some(err(3, ParseErrorKind::BadPort)),
            "stream_port {value:?}"
        );
        assert_eq!(
            agent_error(&conf("10.0.0.1", "1", value)),
            Some(err(4, ParseErrorKind::BadPort)),
            "enrollment_port {value:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// failsafe.conf
// ---------------------------------------------------------------------------

fn failsafe(value: &str) -> Result<Vec<Prefix>, ParseError> {
    parse_failsafe_conf(format!("[failsafe]\nallow_ssh_from = {value}\n").as_bytes())
}

fn failsafe_text(text: &str) -> Option<ParseError> {
    parse_failsafe_conf(text.as_bytes()).err()
}

#[test]
fn failsafe_conf_prefixes() {
    let text = "[failsafe]\nallow_ssh_from = 10.46.99.0/24, 2001:db8:46:99::/64";
    let p = parse_failsafe_conf(text.as_bytes()).unwrap();
    let six = a6([0x2001, 0x0db8, 0x0046, 0x0099, 0, 0, 0, 0]);
    assert_eq!(p, [prefix4([10, 46, 99, 0], 24), prefix6(six, 64)]);
}

#[test]
fn failsafe_conf_empty_value_is_an_empty_list() {
    assert_eq!(failsafe("").unwrap(), Vec::<Prefix>::new());
    let no_lf = parse_failsafe_conf(b"[failsafe]\nallow_ssh_from =");
    assert_eq!(no_lf.unwrap(), Vec::<Prefix>::new());
}

#[test]
fn failsafe_conf_limits() {
    let list = |n: u8| -> String {
        let items: Vec<String> = (0..n).map(|i| format!("10.{i}.0.0/16")).collect();
        items.join(", ")
    };
    assert_eq!(failsafe(&list(64)).unwrap().len(), 64);
    assert_eq!(
        failsafe(&list(65)).err(),
        Some(err(2, ParseErrorKind::TooManyPrefixes))
    );
}

#[test]
fn failsafe_conf_bad_prefixes() {
    let bad = [
        "10.0.0.0/0",
        "::/0",
        "10.0.0.0/33",
        "::/129",
        "10.0.0.1/24",
        "10.0.0.0",
        "10.0.0.0/024",
        "10.0.0.0/",
        "224.0.0.0/4",
        "::ffff:10.0.0.0/120",
        "10.0.0.0/8,",
    ];
    for value in bad {
        assert_eq!(
            failsafe(value).err(),
            Some(err(2, ParseErrorKind::BadPrefix)),
            "{value:?}"
        );
    }
}

#[test]
fn failsafe_conf_unspecified_base_allowed() {
    assert_eq!(failsafe("0.0.0.0/1").unwrap(), [prefix4([0, 0, 0, 0], 1)]);
    assert_eq!(failsafe("::/1").unwrap(), [prefix6([0; 16], 1)]);
}

#[test]
fn failsafe_conf_structure() {
    assert_eq!(
        failsafe_text("[failsafe]\n"),
        Some(err(0, ParseErrorKind::MissingKey))
    );
    assert_eq!(
        failsafe_text("[failsafe]\nother = 1\n"),
        Some(err(2, ParseErrorKind::UnknownKey))
    );
    assert_eq!(
        failsafe_text("[controller]\n"),
        Some(err(1, ParseErrorKind::UnknownSection))
    );
}

// ---------------------------------------------------------------------------
// Key names and key files
// ---------------------------------------------------------------------------

#[test]
fn key_names() {
    assert_eq!(parse_key_name(b"0.pub"), Some(0));
    assert_eq!(parse_key_name(b"7.pub"), Some(7));
    assert_eq!(parse_key_name(b"255.pub"), Some(255));
    let bad: [&[u8]; 8] = [
        b"256.pub",
        b"07.pub",
        b".pub",
        b"1.PUB",
        b"1.pub~",
        b"+1.pub",
        b"1.pub.bak",
        b"1",
    ];
    for name in bad {
        assert_eq!(parse_key_name(name), None, "{name:?}");
    }
}

#[test]
fn key_files() {
    let text = hex_of(&vector_key(1));
    assert_eq!(text.len(), 64);
    assert!(parse_key_file(text.as_bytes()).is_some());
    assert!(parse_key_file(format!("{text}\n").as_bytes()).is_some());

    let bad = [
        text.to_uppercase(),
        text[..63].to_string(),
        format!("{text}0"),
        format!("{text}\n\n"),
        format!("{text}\r\n"),
        format!(" {text}"),
    ];
    for file in bad {
        assert!(parse_key_file(file.as_bytes()).is_none(), "{file:?}");
    }
}

// ---------------------------------------------------------------------------
// host-id
// ---------------------------------------------------------------------------

#[test]
fn host_ids() {
    let id = "00112233-4455-6677-8899-aabbccddeeff";
    let want: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    assert_eq!(parse_host_id(id.as_bytes()), Some(want));
    assert_eq!(parse_host_id(format!("{id}\n").as_bytes()), Some(want));

    let bad = [
        id.to_uppercase(),
        id.replace('-', ""),
        format!("{{{id}}}"),
        "00000000-0000-0000-0000-000000000000".to_string(),
        format!("{id}\n\n"),
        format!("{id} "),
        id[..35].to_string(),
        format!("{id}0"),
    ];
    for text in bad {
        assert_eq!(parse_host_id(text.as_bytes()), None, "{text:?}");
    }
}

// ---------------------------------------------------------------------------
// helper_config and Exit
// ---------------------------------------------------------------------------

fn controller() -> ControllerConfig {
    ControllerConfig {
        addresses: vec![v4([10, 46, 10, 5])],
        stream_port: 9443,
        enrollment_port: 9444,
    }
}

fn public_key() -> PublicKey {
    PublicKey::from_bytes(&vector_key(1)).unwrap()
}

/// The Ed25519 base point, a valid key other than key 1 of vectors.txt.
fn other_key() -> PublicKey {
    let mut bytes = [0x66u8; 32];
    bytes[0] = 0x58;
    PublicKey::from_bytes(&bytes).unwrap()
}

fn inputs(failsafe: Option<Vec<Prefix>>, host_id: Option<[u8; 16]>) -> HelperInputs {
    HelperInputs {
        controller: controller(),
        failsafe,
        keys: vec![(1, public_key()), (2, other_key())],
        host_id,
    }
}

const AGENT_UID: u32 = 64999;

#[test]
fn helper_config_builds_both_from_one_reading() {
    let small = || Limits {
        max_sets: 8,
        max_set_elements: 16,
        max_rules: 8,
        max_icmp_types: 64,
    };

    let (_, c) = helper_config(inputs(None, None), AGENT_UID, small())
        .ok()
        .unwrap();
    assert_eq!(c.host_id, [0; 16]);
    assert!(!c.failsafe_configured);
    let ids: Vec<u8> = c.keys.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, [1, 2]);
    // The key material stays with its ID: `minimal` is signed by key 1.
    let digest = vector_digest("minimal");
    let signature = vector_signature("minimal");
    assert!(verify_digest(&digest, 1, &signature, &c.keys).is_ok());
    assert!(verify_digest(&digest, 2, &signature, &c.keys).is_err());
    assert_eq!((c.limits.max_sets, c.limits.max_set_elements), (8, 16));
    assert_eq!((c.limits.max_rules, c.limits.max_icmp_types), (8, 64));

    let id = [0x5a; 16];
    let (host, c) = helper_config(inputs(None, Some(id)), AGENT_UID, DEFAULT_LIMITS)
        .ok()
        .unwrap();
    assert_eq!(c.host_id, id);
    assert!(!host.has_failsafe());
    assert_eq!(c.failsafe_configured, host.has_failsafe());

    let (host, c) = helper_config(inputs(Some(vec![]), None), AGENT_UID, DEFAULT_LIMITS)
        .ok()
        .unwrap();
    assert!(c.failsafe_configured);
    assert_eq!(c.failsafe_configured, host.has_failsafe());

    let one = vec![prefix4([10, 46, 99, 0], 24)];
    let (host, c) = helper_config(inputs(Some(one), None), AGENT_UID, DEFAULT_LIMITS)
        .ok()
        .unwrap();
    assert!(c.failsafe_configured);
    assert!(host.has_failsafe());
}

#[test]
fn helper_config_propagates_config_errors() {
    let mut empty = inputs(None, None);
    empty.controller.addresses.clear();
    assert_eq!(
        helper_config(empty, AGENT_UID, DEFAULT_LIMITS).err(),
        Some(ConfigError::NoControllerAddress)
    );

    let zero = Prefix {
        family: Family::Ipv4,
        len: 0,
        addr: a4([0; 4]),
    };
    assert_eq!(
        helper_config(inputs(Some(vec![zero]), None), AGENT_UID, DEFAULT_LIMITS).err(),
        Some(ConfigError::BadPrefix)
    );
}

#[test]
fn exit_codes() {
    let table = [
        (Exit::Usage, 2),
        (Exit::NotLinux, 3),
        (Exit::Environment, 10),
        (Exit::Configuration, 11),
        (Exit::KernelInit, 12),
        (Exit::IpcSetup, 13),
        (Exit::ChannelClosed, 20),
        (Exit::ChannelFailed, 21),
        (Exit::HelperHeartbeat, 22),
        (Exit::ClientResponse, 23),
        (Exit::BackendFatal, 30),
        (Exit::ReadyFailed, 31),
        (Exit::PollInvariant, 32),
    ];
    for (exit, code) in table {
        assert_eq!(exit.code(), code, "{exit:?}");
    }
}
