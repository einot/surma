//! Seeds of the `agent_inputs` and `saved_ruleset` targets (ADR 0003 D4),
//! and what each must make the crate return, which the corpus tool checks
//! against the value the target function returns. The expected results are
//! literals written from the rules of ADR 0004 D4 and, for `surma.conf`,
//! `agent.conf` and `helper.conf`, ADR 0005 D2 and D6 (U13), never the
//! result of a parser. The input layouts are in `agent_inputs.rs` and
//! `saved_ruleset.rs`.

use surma_agent_core::{AgentConfig, ControllerConfig, HelperConfig, ParseError, ParseErrorKind};
use surma_ipc::ruleset::{Family, Prefix, PublicKey};
use surma_nft::{Address, Millis};

use crate::agent_inputs::{
    describe_agent, describe_config, describe_helper, describe_prefixes, describe_result,
};
use crate::examples::{HOST, minimal};
use crate::hex::to_hex;
use crate::seeds::Seed;
use crate::vectors::vectors;

/// What the crate returned on an input, one variant per parser, as the
/// target function gives it back after its oracle held.
pub enum AgentObserved {
    SurmaConf(Result<ControllerConfig, ParseError>),
    HelperConf(Result<HelperConfig, ParseError>),
    AgentConf(Result<AgentConfig, ParseError>),
    FailsafeConf(Result<Vec<Prefix>, ParseError>),
    KeyName(Option<u8>),
    KeyFile(Option<PublicKey>),
    HostId(Option<[u8; 16]>),
    /// `None` if `SavedRuleset::new` refused the file.
    Saved(Option<SavedSummary>),
}

/// What an accepted saved ruleset gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSummary {
    pub generation: u64,
    pub messages: usize,
    /// The messages of each operation: `SYNC_BEGIN`, `SYNC_SET`,
    /// `SYNC_ELEMENT`, `SYNC_RULE` and `SYNC_COMMIT`.
    pub operations: [usize; 5],
    /// The payload bytes of all messages.
    pub bytes: usize,
}

/// The key a key file must give.
pub struct KeyExpected {
    pub bytes: [u8; 32],
    /// Whether the key verifies the signature of the vector `minimal`.
    pub verifies_minimal: bool,
}

/// What a seed must make the crate return.
pub enum AgentExpected {
    SurmaConf(Result<ControllerConfig, ParseError>),
    HelperConf(Result<HelperConfig, ParseError>),
    AgentConf(Result<AgentConfig, ParseError>),
    FailsafeConf(Result<Vec<Prefix>, ParseError>),
    KeyName(Option<u8>),
    KeyFile(Option<KeyExpected>),
    HostId(Option<[u8; 16]>),
    Saved(Option<SavedSummary>),
}

fn verdict(name: &str, same: bool, got: String, want: String) -> Result<(), String> {
    if same {
        Ok(())
    } else {
        Err(format!("seed {name}: got {got}, expected {want}"))
    }
}

fn check_key(name: &str, want: &KeyExpected, got: &PublicKey) -> Result<(), String> {
    let hex = to_hex(&want.bytes);
    let Some(key) = PublicKey::from_bytes(&want.bytes) else {
        return Err(format!("seed {name}: the expected key {hex} is not a key"));
    };
    if format!("{key:?}") != format!("{got:?}") {
        return Err(format!("seed {name}: got another key than {hex}"));
    }
    let m = minimal();
    let verifies = surma_ruleset::verify(&m.ruleset, &m.signature, &[(1, *got)]).is_ok();
    verdict(
        name,
        verifies == want.verifies_minimal,
        format!("a key that verifies minimal: {verifies}"),
        format!("{}", want.verifies_minimal),
    )
}

impl AgentExpected {
    /// Compares what the crate returned with the expectation; the error says
    /// what differs.
    pub fn check(&self, name: &str, got: &AgentObserved) -> Result<(), String> {
        match (self, got) {
            (AgentExpected::SurmaConf(want), AgentObserved::SurmaConf(got)) => verdict(
                name,
                want == got,
                describe_result(got, describe_config),
                describe_result(want, describe_config),
            ),
            (AgentExpected::HelperConf(want), AgentObserved::HelperConf(got)) => verdict(
                name,
                want == got,
                describe_result(got, describe_helper),
                describe_result(want, describe_helper),
            ),
            (AgentExpected::AgentConf(want), AgentObserved::AgentConf(got)) => verdict(
                name,
                want == got,
                describe_result(got, describe_agent),
                describe_result(want, describe_agent),
            ),
            (AgentExpected::FailsafeConf(want), AgentObserved::FailsafeConf(got)) => {
                let describe = |v: &Vec<Prefix>| describe_prefixes(v);
                verdict(
                    name,
                    want == got,
                    describe_result(got, describe),
                    describe_result(want, describe),
                )
            }
            (AgentExpected::KeyName(want), AgentObserved::KeyName(got)) => {
                verdict(name, want == got, format!("{got:?}"), format!("{want:?}"))
            }
            (AgentExpected::KeyFile(want), AgentObserved::KeyFile(got)) => match (want, got) {
                (None, None) => Ok(()),
                (Some(want), Some(got)) => check_key(name, want, got),
                (None, Some(_)) => Err(format!("seed {name}: got a key, expected none")),
                (Some(_), None) => Err(format!("seed {name}: got no key, expected one")),
            },
            (AgentExpected::HostId(want), AgentObserved::HostId(got)) => {
                let describe = |id: &Option<[u8; 16]>| match id {
                    Some(id) => to_hex(id),
                    None => "none".to_owned(),
                };
                verdict(name, want == got, describe(got), describe(want))
            }
            (AgentExpected::Saved(want), AgentObserved::Saved(got)) => {
                verdict(name, want == got, format!("{got:?}"), format!("{want:?}"))
            }
            _ => Err(format!("seed {name}: the crate ran another parser")),
        }
    }
}

fn agent_seed(name: String, bytes: Vec<u8>, expected: AgentExpected) -> Seed {
    Seed {
        name,
        bytes,
        expected: None,
        nft: None,
        agent: Some(expected),
    }
}

// ---------------------------------------------------------------------
// agent_inputs

/// Selector bytes of the layout.
const SURMA_CONF: u8 = 0;
const FAILSAFE_CONF: u8 = 1;
const KEY_NAME: u8 = 2;
const KEY_FILE: u8 = 3;
const HOST_ID: u8 = 4;
const SURMA_CONF_PADDED: u8 = 5;
const FAILSAFE_CONF_PADDED: u8 = 6;
const HELPER_CONF: u8 = 7;
const AGENT_CONF: u8 = 8;
const HELPER_CONF_PADDED: u8 = 9;
const AGENT_CONF_PADDED: u8 = 10;

/// The error of a file over 65,536 bytes.
const TOO_LARGE: ParseError = ParseError {
    line: 0,
    kind: ParseErrorKind::TooLarge,
};

/// A valid `surma.conf` of four lines.
const M: &str = "[controller]\naddresses=10.46.10.5\nstream_port=9443\nenrollment_port=9444\n";

/// A valid `agent.conf` of two lines.
const A: &str = "[controller]\nendpoint=x\n";

/// The example `surma.conf`.
const SURMA_EXAMPLE: &str = "\
# /etc/surma/surma.conf

[controller]
stream_port      = 9443
enrollment_port  = 9444
# Addresses for the self-preservation rules and the
# IPAddressAllow= list of surma-agent.service. Must cover
# every address the endpoint in agent.conf resolves to.
addresses        = 10.46.10.5, 10.46.10.6, 2001:db8:46:10::5
";

/// The example `agent.conf`.
const AGENT_EXAMPLE: &str = "\
# /etc/surma/agent.conf

[controller]
endpoint              = surma.example.com
ca_cert               = /etc/surma/ca.pem

[bootstrap]
token_file            = /etc/surma/bootstrap-token

[security]
landlock_required     = true    # refuse to start without Landlock

[timers]
heartbeat_interval    = 60      # seconds
status_poll_interval  = 30      # seconds (helper status, drift)
failsafe_timeout      = 0       # seconds, 0 = disabled
reconnect_max_backoff = 60      # seconds

[logging]
level                 = info    # debug, info, warn, error
";

/// The example `helper.conf`.
const HELPER_EXAMPLE: &str = "\
# /etc/surma/helper.conf (optional)

[timers]
# How long the network waits at boot for the rules to be
# restored. Less: it may start earlier without rules. More:
# a host that cannot restore them is unreachable for longer.
boot_wait_limit   = 30      # seconds, 10 to 300

[security]
landlock_required = true    # refuse to start without Landlock
";

/// `M` with tabs and spaces in every place that allows them.
const M_BLANKS: &str = "\t \n \t[ \tcontroller\t ]\t \n\t addresses \t=\t 10.46.10.5 \t\n \
\tstream_port\t = \t9443\t \n\t enrollment_port \t=\t 9444 \t\n";

fn v4(a: [u8; 4]) -> Address {
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&a);
    Address {
        family: Family::Ipv4,
        addr,
    }
}

fn v6(groups: [u16; 8]) -> Address {
    let mut addr = [0u8; 16];
    for (to, group) in addr.as_chunks_mut::<2>().0.iter_mut().zip(groups) {
        *to = group.to_be_bytes();
    }
    Address {
        family: Family::Ipv6,
        addr,
    }
}

fn net(a: Address, len: u8) -> Prefix {
    Prefix {
        family: a.family,
        len,
        addr: a.addr,
    }
}

fn config(addresses: Vec<Address>, stream_port: u16, enrollment_port: u16) -> ControllerConfig {
    ControllerConfig {
        addresses,
        stream_port,
        enrollment_port,
    }
}

/// The values of `M`.
fn m_config() -> ControllerConfig {
    config(vec![v4([10, 46, 10, 5])], 9443, 9444)
}

/// `M` with other values of `addresses` and `stream_port`.
fn m_with(addresses: &str, stream_port: &str) -> String {
    format!(
        "[controller]\naddresses={addresses}\nstream_port={stream_port}\nenrollment_port=9444\n"
    )
}

fn selected(selector: u8, input: &[u8]) -> Vec<u8> {
    let mut b = vec![selector];
    b.extend_from_slice(input);
    b
}

/// A padded file of 65,529 + `extra` bytes.
fn padded(selector: u8, extra: u8, text: &str) -> Vec<u8> {
    let mut b = vec![selector, extra];
    b.extend_from_slice(text.as_bytes());
    b
}

/// An accepted `surma.conf`.
fn conf_ok(name: &str, text: &str, want: ControllerConfig) -> Seed {
    let bytes = selected(SURMA_CONF, text.as_bytes());
    let name = format!("surma-conf-{name}");
    agent_seed(name, bytes, AgentExpected::SurmaConf(Ok(want)))
}

/// A refused `surma.conf`.
fn conf_err(name: &str, text: impl AsRef<[u8]>, line: u32, kind: ParseErrorKind) -> Seed {
    let bytes = selected(SURMA_CONF, text.as_ref());
    let want = Err(ParseError { line, kind });
    let name = format!("surma-conf-{name}");
    agent_seed(name, bytes, AgentExpected::SurmaConf(want))
}

/// A list with a comma between the items.
fn listed(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(",")
}

fn surma_conf_accepted(seeds: &mut Vec<Seed>) {
    let addresses = vec![
        v4([10, 46, 10, 5]),
        v4([10, 46, 10, 6]),
        v6([0x2001, 0xdb8, 0x46, 0x10, 0, 0, 0, 5]),
    ];
    let want = config(addresses, 9443, 9444);
    seeds.push(conf_ok("example", SURMA_EXAMPLE, want));
    seeds.push(conf_ok("m", M, m_config()));
    let text = "[controller]\naddresses=10.46.10.5\nstream_port=9443\nenrollment_port=9444";
    seeds.push(conf_ok("no-last-lf", text, m_config()));
    seeds.push(conf_ok("blanks", M_BLANKS, m_config()));
    let text = m_with("10.46.10.5", "9443#9999");
    seeds.push(conf_ok("comment-after-value", &text, m_config()));
    let text = format!("{}\n{M}", "#".repeat(1_024));
    seeds.push(conf_ok("longest-line", &text, m_config()));
    let text = format!("{M}# \x7E\n");
    seeds.push(conf_ok("comment-tilde", &text, m_config()));

    let text = m_with(&listed((1..=16).map(|i| format!("10.46.10.{i}"))), "9443");
    let addresses = (1..=16).map(|i| v4([10, 46, 10, i])).collect();
    let want = config(addresses, 9443, 9444);
    seeds.push(conf_ok("sixteen-addresses", &text, want));
    let text = "[controller]\naddresses=10.46.10.5\nstream_port=1\nenrollment_port=65535\n";
    let want = config(vec![v4([10, 46, 10, 5])], 1, 65535);
    seeds.push(conf_ok("port-bounds", text, want));

    let mut alone = |name: &str, address: &str, want: Address| {
        let name = format!("address-{name}");
        let want = config(vec![want], 9443, 9444);
        seeds.push(conf_ok(&name, &m_with(address, "9443"), want));
    };
    alone("v4-loopback", "127.0.0.1", v4([127, 0, 0, 1]));
    alone("v4-reserved", "240.0.0.1", v4([240, 0, 0, 1]));
    let want = v4([255, 255, 255, 254]);
    alone("v4-below-broadcast", "255.255.255.254", want);
    let want = v4([223, 255, 255, 255]);
    alone("v4-below-multicast", "223.255.255.255", want);
    alone("v6-loopback", "::1", v6([0, 0, 0, 0, 0, 0, 0, 1]));
    let want = v6([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
    alone("v6-link-local", "fe80::1", want);
    let want = v6([0xfeff, 0, 0, 0, 0, 0, 0, 1]);
    alone("v6-below-multicast", "feff::1", want);
    let want = v6([0, 0, 0, 0, 0, 0, 0xc000, 0x201]);
    alone("v6-compatible", "::192.0.2.1", want);
    let want = v6([0, 0, 0, 0, 0, 0xfffe, 0xc000, 0x201]);
    alone("v6-beside-mapped", "::fffe:192.0.2.1", want);
    let want = v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xa]);
    alone("v6-uppercase", "2001:DB8::A", want);
    let want = v6([0x2001, 0xdb8, 1, 2, 3, 4, 5, 0]);
    alone("v6-gap-of-one", "2001:db8:1:2:3:4:5::", want);
    let want = v6([0x2001, 0xdb8, 1, 2, 3, 4, 0xc000, 0x201]);
    alone("v6-quad-at-end", "2001:db8:1:2:3:4:192.0.2.1", want);

    let bytes = padded(SURMA_CONF_PADDED, 7, M);
    let want = AgentExpected::SurmaConf(Ok(m_config()));
    seeds.push(agent_seed("surma-conf-largest".to_string(), bytes, want));
}

/// Errors of the whole file, and of lines whatever their key.
fn surma_conf_refused(seeds: &mut Vec<Seed>) {
    use ParseErrorKind::*;

    seeds.push(conf_err("empty", "", 0, MissingSection));
    let text = "# x\n";
    seeds.push(conf_err("no-controller", text, 0, MissingSection));
    let text = "[controller]\nstream_port=9443\nenrollment_port=9444\n";
    seeds.push(conf_err("no-addresses", text, 0, MissingKey));
    let text = "[controller]\naddresses=10.46.10.5\nenrollment_port=9444\n";
    seeds.push(conf_err("no-stream-port", text, 0, MissingKey));
    let text = "[controller]\naddresses=10.46.10.5\nstream_port=9443\n";
    seeds.push(conf_err("no-enrollment-port", text, 0, MissingKey));

    let with_foo = format!("foo\n{M}");
    for (name, text) in [("too-large", M), ("too-large-foo", with_foo.as_str())] {
        let bytes = padded(SURMA_CONF_PADDED, 8, text);
        let want = AgentExpected::SurmaConf(Err(TOO_LARGE));
        seeds.push(agent_seed(format!("surma-conf-{name}"), bytes, want));
    }

    let text = format!("{}\n{M}", "#".repeat(1_025));
    seeds.push(conf_err("line-too-long", text, 1, LineTooLong));
    let text = M.replacen('\n', "\r\n", 1);
    seeds.push(conf_err("cr-lf", text, 1, BadByte));
    for (name, byte) in [("nul", 0), ("us", 0x1F), ("del", 0x7F), ("high", 0x80)] {
        let mut text = M.as_bytes().to_vec();
        text.extend_from_slice(&[b'#', b' ', byte, b'\n']);
        let name = format!("comment-{name}");
        seeds.push(conf_err(&name, text, 5, BadByte));
    }

    // A fifth line, or a fifth and a sixth, after `M`.
    let fifth = [
        ("syntax-word", "foo", Syntax),
        ("syntax-open-section", "[controller", Syntax),
        ("syntax-uppercase-section", "[Logging]", Syntax),
        ("syntax-after-section", "[logging]x", Syntax),
        ("syntax-digit-first", "9x=1", Syntax),
        ("syntax-no-key", "=1", Syntax),
        ("syntax-uppercase-key", "Level=1", Syntax),
        ("unknown-section", "[other]", UnknownSection),
        ("unknown-key", "foo=1", UnknownKey),
        ("key-of-agent-conf", "endpoint=x", UnknownKey),
        ("section-of-other-files", "[timers]", UnknownSection),
        ("duplicate-section", "[controller]", DuplicateSection),
        ("duplicate-key", "stream_port=9443", DuplicateKey),
        ("first-bad-line", "foo=1\nfoo", UnknownKey),
    ];
    for (name, line, kind) in fifth {
        seeds.push(conf_err(name, format!("{M}{line}\n"), 5, kind));
    }
    let text = "# x\nbogus\n";
    seeds.push(conf_err("line-before-missing", text, 2, Syntax));
    let text = format!("stream_port=9443\n{M}");
    seeds.push(conf_err("outside-section", text, 1, OutsideSection));
}

/// Errors in the values of `surma.conf`.
fn surma_conf_bad_values(seeds: &mut Vec<Seed>) {
    let text = m_with(&listed((1..=17).map(|i| format!("10.46.10.{i}"))), "9443");
    let kind = ParseErrorKind::TooManyAddresses;
    seeds.push(conf_err("seventeen-addresses", text, 2, kind));

    let bad_addresses = [
        ("empty", ""),
        ("trailing-comma", "10.46.10.5,"),
        ("v4-unspecified", "0.0.0.0"),
        ("v6-unspecified", "::"),
        ("broadcast", "255.255.255.255"),
        ("v4-multicast-first", "224.0.0.1"),
        ("v4-multicast-last", "239.255.255.255"),
        ("v6-multicast", "ff02::1"),
        ("mapped-quad", "::ffff:192.0.2.1"),
        ("mapped-hex", "::ffff:c000:201"),
        ("v4-leading-zero", "10.46.010.5"),
        ("v4-octet-256", "10.46.10.256"),
        ("v4-three-octets", "10.46.10"),
        ("v4-five-octets", "10.46.10.5.1"),
        ("v4-with-length", "10.46.10.5/32"),
        ("v6-zone", "2001:db8::1%eth0"),
        ("v6-brackets", "[2001:db8::1]"),
        ("v6-three-colons", "2001:db8:::1"),
        ("v6-two-gaps", "2001:db8::1::2"),
        ("v6-five-digits", "2001:db8:12345::1"),
        ("v6-seven-groups", "2001:db8:1:2:3:4:5"),
        ("v6-nine-groups", "2001:db8:1:2:3:4:5:6:7"),
        ("v6-quad-leading-zero", "2001:db8::192.0.2.01"),
    ];
    for (name, address) in bad_addresses {
        let name = format!("bad-address-{name}");
        let text = m_with(address, "9443");
        seeds.push(conf_err(&name, text, 2, ParseErrorKind::BadAddress));
    }

    let bad_ports = [
        ("empty", ""),
        ("zero", "0"),
        ("65536", "65536"),
        ("leading-zero", "09443"),
        ("plus", "+9443"),
        ("minus", "-1"),
        ("two", "9443 9444"),
        ("letter", "94a3"),
        ("over-32-bits", "4294967297"),
    ];
    for (name, port) in bad_ports {
        let name = format!("bad-port-{name}");
        let text = m_with("10.46.10.5", port);
        seeds.push(conf_err(&name, text, 3, ParseErrorKind::BadPort));
    }
}

fn agent_ok(name: &str, text: &str) -> Seed {
    let bytes = selected(AGENT_CONF, text.as_bytes());
    let want = AgentExpected::AgentConf(Ok(AgentConfig {}));
    agent_seed(format!("agent-conf-{name}"), bytes, want)
}

fn agent_err(name: &str, text: &str, line: u32, kind: ParseErrorKind) -> Seed {
    let bytes = selected(AGENT_CONF, text.as_bytes());
    let want = AgentExpected::AgentConf(Err(ParseError { line, kind }));
    agent_seed(format!("agent-conf-{name}"), bytes, want)
}

fn agent_conf(seeds: &mut Vec<Seed>) {
    use ParseErrorKind::*;

    seeds.push(agent_ok("example", AGENT_EXAMPLE));
    seeds.push(agent_ok("a", A));
    let text = format!("{A}[logging]\nlevel=a=b\n");
    seeds.push(agent_ok("value-with-equals", &text));
    let text = format!("{A}[logging]\nlevel=\n");
    seeds.push(agent_ok("empty-value", &text));
    let bytes = padded(AGENT_CONF_PADDED, 7, A);
    let want = AgentExpected::AgentConf(Ok(AgentConfig {}));
    seeds.push(agent_seed("agent-conf-largest".to_string(), bytes, want));

    let bytes = padded(AGENT_CONF_PADDED, 8, A);
    let want = AgentExpected::AgentConf(Err(TOO_LARGE));
    let name = "agent-conf-too-large".to_string();
    seeds.push(agent_seed(name, bytes, want));
    seeds.push(agent_err("empty", "", 0, MissingSection));
    let text = "[logging]\n";
    seeds.push(agent_err("no-controller", text, 0, MissingSection));
    let text = "[controller]\nca_cert=x\n";
    seeds.push(agent_err("no-endpoint", text, 0, MissingKey));
    let text = "[logging]\nbogus\n";
    seeds.push(agent_err("line-before-missing", text, 2, Syntax));
    let text = format!("{A}stream_port=9443\n");
    seeds.push(agent_err("key-of-surma-conf", &text, 3, UnknownKey));
    let text = format!("{A}[timers]\nboot_wait_limit=30\n");
    seeds.push(agent_err("key-of-helper-conf", &text, 4, UnknownKey));
    let text = format!("{A}level=info\n");
    seeds.push(agent_err("key-of-other-section", &text, 3, UnknownKey));
    let text = format!("{A}endpoint=x\n");
    seeds.push(agent_err("duplicate-key", &text, 3, DuplicateKey));
}

fn boot_wait_text(value: &str) -> String {
    format!("[timers]\nboot_wait_limit={value}\n")
}

/// `millis` is the limit the file must give.
fn helper_expected(millis: u64) -> AgentExpected {
    AgentExpected::HelperConf(Ok(HelperConfig {
        boot_wait_limit: Millis(millis),
    }))
}

fn helper_ok(name: &str, text: &str, millis: u64) -> Seed {
    let bytes = selected(HELPER_CONF, text.as_bytes());
    let name = format!("helper-conf-{name}");
    agent_seed(name, bytes, helper_expected(millis))
}

fn helper_err(name: &str, text: &str, line: u32, kind: ParseErrorKind) -> Seed {
    let bytes = selected(HELPER_CONF, text.as_bytes());
    let want = AgentExpected::HelperConf(Err(ParseError { line, kind }));
    agent_seed(format!("helper-conf-{name}"), bytes, want)
}

fn helper_conf(seeds: &mut Vec<Seed>) {
    use ParseErrorKind::*;

    seeds.push(helper_ok("example", HELPER_EXAMPLE, 30_000));
    seeds.push(helper_ok("empty", "", 30_000));
    seeds.push(helper_ok("no-limit", "[timers]\n", 30_000));
    seeds.push(helper_ok("least", &boot_wait_text("10"), 10_000));
    seeds.push(helper_ok("greatest", &boot_wait_text("300"), 300_000));
    let bytes = padded(HELPER_CONF_PADDED, 7, &boot_wait_text("10"));
    let name = "helper-conf-largest".to_string();
    seeds.push(agent_seed(name, bytes, helper_expected(10_000)));

    let bytes = padded(HELPER_CONF_PADDED, 8, &boot_wait_text("10"));
    let want = AgentExpected::HelperConf(Err(TOO_LARGE));
    let name = "helper-conf-too-large".to_string();
    seeds.push(agent_seed(name, bytes, want));
    let text = "[controller]\n";
    seeds.push(helper_err(
        "section-of-other-files",
        text,
        1,
        UnknownSection,
    ));
    let text = "[timers]\nfailsafe_timeout=0\n";
    seeds.push(helper_err("key-of-agent-conf", text, 2, UnknownKey));
    let text = "[security]\nboot_wait_limit=30\n";
    seeds.push(helper_err("key-of-other-section", text, 2, UnknownKey));
    let text = "[timers]\nboot_wait_limit=30\nboot_wait_limit=30\n";
    seeds.push(helper_err("duplicate-key", text, 3, DuplicateKey));

    let bad_limits = [
        ("9", "9"),
        ("301", "301"),
        ("zero", "0"),
        ("leading-zero", "010"),
        ("plus", "+30"),
        ("minus", "-30"),
        ("unit", "30s"),
        ("two", "30 30"),
        ("empty", ""),
        ("over-32-bits", "4294967326"),
    ];
    for (name, value) in bad_limits {
        let name = format!("bad-limit-{name}");
        let text = boot_wait_text(value);
        seeds.push(helper_err(&name, &text, 2, BadBootWaitLimit));
    }
}

fn failsafe_text(value: &str) -> String {
    format!("[failsafe]\nallow_ssh_from={value}\n")
}

fn failsafe_ok(name: &str, value: &str, want: Vec<Prefix>) -> Seed {
    let bytes = selected(FAILSAFE_CONF, failsafe_text(value).as_bytes());
    let name = format!("failsafe-conf-{name}");
    agent_seed(name, bytes, AgentExpected::FailsafeConf(Ok(want)))
}

fn failsafe_err(name: &str, text: &str, line: u32, kind: ParseErrorKind) -> Seed {
    let bytes = selected(FAILSAFE_CONF, text.as_bytes());
    let want = Err(ParseError { line, kind });
    let name = format!("failsafe-conf-{name}");
    agent_seed(name, bytes, AgentExpected::FailsafeConf(want))
}

fn failsafe_conf_accepted(seeds: &mut Vec<Seed>) {
    let v4_net = net(v4([10, 46, 10, 0]), 24);
    let v6_net = net(v6([0x2001, 0xdb8, 0x46, 0x10, 0, 0, 0, 0]), 64);
    let value = "10.46.10.0/24, 2001:db8:46:10::/64";
    seeds.push(failsafe_ok("two", value, vec![v4_net, v6_net]));
    seeds.push(failsafe_ok("empty-list", "", Vec::new()));
    let want = vec![net(v4([10, 46, 10, 5]), 32)];
    seeds.push(failsafe_ok("v4-host", "10.46.10.5/32", want));
    let want = vec![net(v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]), 128)];
    seeds.push(failsafe_ok("v6-host", "2001:db8::1/128", want));
    let want = vec![net(v4([10, 46, 10, 128]), 25)];
    seeds.push(failsafe_ok("v4-half", "10.46.10.128/25", want));
    let want = vec![net(v4([0, 0, 0, 0]), 1)];
    seeds.push(failsafe_ok("v4-length-1", "0.0.0.0/1", want));
    let want = vec![net(v6([0, 0, 0, 0, 0, 0, 0, 0]), 1)];
    seeds.push(failsafe_ok("v6-length-1", "::/1", want));
    let value = listed((0..64).map(|i| format!("10.46.{i}.0/24")));
    let want = (0..64).map(|i| net(v4([10, 46, i, 0]), 24)).collect();
    seeds.push(failsafe_ok("sixty-four", &value, want));

    let bytes = padded(FAILSAFE_CONF_PADDED, 7, &failsafe_text("10.46.10.0/24"));
    let want = AgentExpected::FailsafeConf(Ok(vec![v4_net]));
    let name = "failsafe-conf-largest".to_string();
    seeds.push(agent_seed(name, bytes, want));
}

fn failsafe_conf_refused(seeds: &mut Vec<Seed>) {
    use ParseErrorKind::*;

    let bytes = padded(FAILSAFE_CONF_PADDED, 8, &failsafe_text("10.46.10.0/24"));
    let want = AgentExpected::FailsafeConf(Err(ParseError {
        line: 0,
        kind: TooLarge,
    }));
    let name = "failsafe-conf-too-large".to_string();
    seeds.push(agent_seed(name, bytes, want));
    seeds.push(failsafe_err("empty", "", 0, MissingSection));
    seeds.push(failsafe_err("no-key", "[failsafe]\n", 0, MissingKey));
    let text = "[controller]\n";
    seeds.push(failsafe_err("unknown-section", text, 1, UnknownSection));
    let text = "[failsafe]\nfoo=1\n";
    seeds.push(failsafe_err("unknown-key", text, 2, UnknownKey));
    let text = failsafe_text(&listed((0..65).map(|i| format!("10.46.{i}.0/24"))));
    seeds.push(failsafe_err("sixty-five", &text, 2, TooManyPrefixes));

    let bad_prefixes = [
        ("no-length", "10.46.10.0"),
        ("v4-length-0", "0.0.0.0/0"),
        ("v6-length-0", "::/0"),
        ("v4-length-33", "10.46.10.0/33"),
        ("v6-length-129", "2001:db8::/129"),
        ("length-leading-zero", "10.46.10.0/024"),
        ("length-280", "10.46.10.0/280"),
        ("v4-host-bit-last", "10.46.10.1/24"),
        ("v4-host-bit-first", "10.46.10.64/25"),
        ("v6-host-bit", "2001:db8::1/127"),
        ("empty-length", "10.46.10.0/"),
        ("no-address", "/24"),
        ("two-lengths", "10.46.10.0/24/24"),
        ("blank-before-slash", "10.46.10.0 /24"),
        ("blank-after-slash", "10.46.10.0/ 24"),
        ("trailing-comma", "10.46.10.0/24,"),
        ("only-comma", ","),
        ("v4-multicast", "224.0.0.0/4"),
        ("broadcast", "255.255.255.255/32"),
        ("v6-multicast", "ff00::/8"),
        ("mapped", "::ffff:0:0/96"),
    ];
    for (name, value) in bad_prefixes {
        let name = format!("bad-prefix-{name}");
        seeds.push(failsafe_err(&name, &failsafe_text(value), 2, BadPrefix));
    }
}

fn key_names(seeds: &mut Vec<Seed>) {
    let cases = [
        ("0", "0.pub", Some(0)),
        ("1", "1.pub", Some(1)),
        ("9", "9.pub", Some(9)),
        ("10", "10.pub", Some(10)),
        ("99", "99.pub", Some(99)),
        ("100", "100.pub", Some(100)),
        ("255", "255.pub", Some(255)),
        ("empty", "", None),
        ("256", "256.pub", None),
        ("leading-zero", "01.pub", None),
        ("two-zeros", "00.pub", None),
        ("no-number", ".pub", None),
        ("no-suffix", "1", None),
        ("uppercase-suffix", "1.PUB", None),
        ("backup", "1.pub~", None),
        ("lf", "1.pub\n", None),
        ("plus", "+1.pub", None),
        ("blank-first", " 1.pub", None),
        ("two-suffixes", "1.pub.pub", None),
        ("swap-file", ".1.pub.swp", None),
    ];
    for (name, text, want) in cases {
        let bytes = selected(KEY_NAME, text.as_bytes());
        let want = AgentExpected::KeyName(want);
        seeds.push(agent_seed(format!("key-name-{name}"), bytes, want));
    }
}

/// The public test key of `vectors.txt`, as a key file holds it.
const K: &str = "9ea42df39cd18426e1bc84bbceae8cac1ef3bee85399ee0c13826d571db9775c";

/// The bytes of `K`.
const K_BYTES: [u8; 32] = [
    0x9e, 0xa4, 0x2d, 0xf3, 0x9c, 0xd1, 0x84, 0x26, 0xe1, 0xbc, 0x84, 0xbb, 0xce, 0xae, 0x8c, 0xac,
    0x1e, 0xf3, 0xbe, 0xe8, 0x53, 0x99, 0xee, 0x0c, 0x13, 0x82, 0x6d, 0x57, 0x1d, 0xb9, 0x77, 0x5c,
];

/// The bytes of the Ed25519 base point.
const BASE_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

fn key_files(seeds: &mut Vec<Seed>) {
    let base = format!("58{}", "66".repeat(31));
    let accepted = [
        ("k", K.to_string(), K_BYTES, true),
        ("k-lf", format!("{K}\n"), K_BYTES, true),
        ("base-point", base, BASE_BYTES, false),
    ];
    for (name, text, bytes, verifies_minimal) in accepted {
        let want = AgentExpected::KeyFile(Some(KeyExpected {
            bytes,
            verifies_minimal,
        }));
        let input = selected(KEY_FILE, text.as_bytes());
        seeds.push(agent_seed(format!("key-file-{name}"), input, want));
    }
    let refused = [
        ("no-curve-point", format!("02{}", "00".repeat(31))),
        ("uppercase", K.to_uppercase()),
        ("63-digits", K[..63].to_string()),
        ("65-digits", format!("{K}0")),
        ("two-lf", format!("{K}\n\n")),
        ("cr-lf", format!("{K}\r\n")),
        ("blank-first", format!(" {K}")),
        ("0x-first", format!("0x{K}")),
        ("not-hex", format!("{}g", &K[..63])),
        ("empty", String::new()),
    ];
    for (name, text) in refused {
        let input = selected(KEY_FILE, text.as_bytes());
        let want = AgentExpected::KeyFile(None);
        seeds.push(agent_seed(format!("key-file-{name}"), input, want));
    }
}

fn host_ids(seeds: &mut Vec<Seed>) {
    let mut push = |name: &str, text: &str, want: Option<[u8; 16]>| {
        let bytes = selected(HOST_ID, text.as_bytes());
        let want = AgentExpected::HostId(want);
        seeds.push(agent_seed(format!("host-id-{name}"), bytes, want));
    };
    let text = "00112233-4455-6677-8899-aabbccddeeff";
    push("host", text, Some(HOST));
    push("host-lf", &format!("{text}\n"), Some(HOST));
    let one = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    push("one", "00000000-0000-0000-0000-000000000001", Some(one));
    let refused = [
        ("zero", "00000000-0000-0000-0000-000000000000"),
        ("zero-lf", "00000000-0000-0000-0000-000000000000\n"),
        ("uppercase", "00112233-4455-6677-8899-AABBCCDDEEFF"),
        ("no-hyphens", "00112233445566778899aabbccddeeff"),
        ("hyphen-early", "0011223-34455-6677-8899-aabbccddeeff"),
        ("digit-for-hyphen", "00112233a4455-6677-8899-aabbccddeeff"),
        ("hyphen-for-digit", "0011223--4455-6677-8899-aabbccddeeff"),
        ("not-hex", "00112233-4455-6677-8899-aabbccddeefg"),
        ("one-fewer", "00112233-4455-6677-8899-aabbccddeef"),
        ("one-more", "00112233-4455-6677-8899-aabbccddeeff0"),
        ("braces", "{00112233-4455-6677-8899-aabbccddeeff}"),
        ("blank-last", "00112233-4455-6677-8899-aabbccddeeff "),
        ("two-lf", "00112233-4455-6677-8899-aabbccddeeff\n\n"),
        ("cr-lf", "00112233-4455-6677-8899-aabbccddeeff\r\n"),
        ("empty", ""),
    ];
    for (name, text) in refused {
        push(name, text, None);
    }
}

pub(crate) fn agent_inputs() -> Vec<Seed> {
    let mut seeds = Vec::new();
    surma_conf_accepted(&mut seeds);
    surma_conf_refused(&mut seeds);
    surma_conf_bad_values(&mut seeds);
    agent_conf(&mut seeds);
    helper_conf(&mut seeds);
    failsafe_conf_accepted(&mut seeds);
    failsafe_conf_refused(&mut seeds);
    key_names(&mut seeds);
    key_files(&mut seeds);
    host_ids(&mut seeds);
    seeds
}

// ---------------------------------------------------------------------
// saved_ruleset

/// The vectors whose ruleset and signature are not a saved ruleset. Every
/// other vector is one, whatever its records and signature are.
const REFUSED_VECTORS: [&str; 13] = [
    "truncated_header",
    "unsupported_format",
    "unknown_feature",
    "zero_host_id",
    "zero_generation",
    "zero_mode",
    "unknown_mode",
    "too_many_rules",
    "too_many_sets",
    "too_many_elements",
    "truncated_record",
    "trailing_byte",
    "signature_truncated",
];

/// The counts of sets, elements and rules.
type HeaderCounts = (u16, u32, u32);

fn size(n: u32) -> usize {
    match usize::try_from(n) {
        Ok(n) => n,
        Err(_) => panic!("harness: a count of {n} does not fit"),
    }
}

/// The summary of an accepted file.
fn accepted(generation: u64, c: HeaderCounts, messages: usize, bytes: usize) -> SavedSummary {
    SavedSummary {
        generation,
        messages,
        operations: [1, usize::from(c.0), size(c.1), size(c.2), 1],
        bytes,
    }
}

/// Every vector, as a file: the ruleset, then the signature.
fn saved_vectors(seeds: &mut Vec<Seed>) {
    for name in REFUSED_VECTORS {
        // Panics if there is no such vector.
        vectors().by_name(name);
    }
    for v in &vectors().vectors {
        let file = [v.ruleset.as_slice(), v.signature.as_slice()].concat();
        let want = if REFUSED_VECTORS.contains(&v.name.as_str()) {
            None
        } else {
            let Some(h) = v.ruleset.first_chunk::<46>() else {
                panic!("harness: vector {} has no whole header", v.name);
            };
            let generation =
                u64::from_le_bytes([h[26], h[27], h[28], h[29], h[30], h[31], h[32], h[33]]);
            let sets = u16::from_le_bytes([h[36], h[37]]);
            let elements = u32::from_le_bytes([h[38], h[39], h[40], h[41]]);
            let rules = u32::from_le_bytes([h[42], h[43], h[44], h[45]]);
            let messages = usize::from(sets) + size(elements) + size(rules) + 2;
            let counts = (sets, elements, rules);
            Some(accepted(generation, counts, messages, file.len()))
        };
        let name = format!("vector-{}", v.name);
        let want = AgentExpected::Saved(want);
        seeds.push(agent_seed(name, selected(0, &file), want));
    }
}

/// The input of a built file: the header of `minimal` with this generation
/// and these counts, and a length `offset` bytes from the announced one.
fn built(generation: u64, (sets, elements, rules): HeaderCounts, offset: i8) -> Vec<u8> {
    let Some(offset) = offset.checked_add(2).and_then(|b| u8::try_from(b).ok()) else {
        panic!("harness: an offset of {offset} bytes");
    };
    let Some(mut header) = minimal().ruleset.first_chunk::<46>().copied() else {
        panic!("harness: minimal has no whole header");
    };
    header[26..34].copy_from_slice(&generation.to_le_bytes());
    header[36..38].copy_from_slice(&sets.to_le_bytes());
    header[38..42].copy_from_slice(&elements.to_le_bytes());
    header[42..46].copy_from_slice(&rules.to_le_bytes());
    let mut b = vec![1, offset];
    b.extend_from_slice(&header);
    // The pattern.
    b.extend_from_slice(&[0xa5, 0x3c, 0x07, 0xf0, 0x5e]);
    b
}

fn saved_built(seeds: &mut Vec<Seed>) {
    // The counts, the messages and the bytes of the file.
    let whole = [
        ("empty", (0, 0, 0), 2, 110),
        ("small", (3, 5, 2), 12, 559),
        ("most-sets", (1024, 0, 0), 1026, 35_950),
        ("most-elements", (0, 16384, 0), 16386, 327_790),
        ("most-rules", (0, 0, 4096), 4098, 499_822),
        ("largest", (1024, 16384, 4096), 21506, 863_342),
    ];
    for (name, counts, messages, bytes) in whole {
        let want = accepted(42, counts, messages, bytes);
        let want = AgentExpected::Saved(Some(want));
        let input = built(42, counts, 0);
        seeds.push(agent_seed(format!("built-{name}"), input, want));
    }
    let input = built(0x0102_0304_0506_0708, (0, 0, 0), 0);
    let want = accepted(0x0102_0304_0506_0708, (0, 0, 0), 2, 110);
    let want = AgentExpected::Saved(Some(want));
    seeds.push(agent_seed("built-generation".to_string(), input, want));

    let refused = [
        ("empty-minus-1", (0, 0, 0), -1),
        ("empty-plus-1", (0, 0, 0), 1),
        ("empty-minus-2", (0, 0, 0), -2),
        ("empty-plus-2", (0, 0, 0), 2),
        ("small-minus-1", (3, 5, 2), -1),
        ("small-plus-1", (3, 5, 2), 1),
        ("largest-minus-1", (1024, 16384, 4096), -1),
        ("largest-plus-1", (1024, 16384, 4096), 1),
        ("too-many-sets", (1025, 0, 0), 0),
        ("too-many-elements", (0, 16385, 0), 0),
        ("too-many-rules", (0, 0, 4097), 0),
        ("largest-counts", (65535, u32::MAX, u32::MAX), 0),
    ];
    for (name, counts, offset) in refused {
        let input = built(42, counts, offset);
        let want = AgentExpected::Saved(None);
        seeds.push(agent_seed(format!("built-{name}"), input, want));
    }
}

pub(crate) fn saved_ruleset() -> Vec<Seed> {
    let mut seeds = Vec::new();
    saved_vectors(&mut seeds);
    saved_built(&mut seeds);
    seeds
}
