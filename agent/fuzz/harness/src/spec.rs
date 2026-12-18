//! The spec's values, written as literals (docs/linux-agent-security-spec.md
//! §17-§24). The oracles use these and not the crates' constants.

use std::sync::Once;

use surma_ruleset::{Code, Limits};

/// The ruleset limits (spec §20, Limits).
pub const SPEC_LIMITS: Limits = Limits {
    max_sets: 1024,
    max_set_elements: 16384,
    max_rules: 4096,
    max_icmp_types: 4096,
};

/// The 30 rejection codes in `surma_ruleset::Code` declaration order.
pub const ALL_CODES: [Code; 30] = [
    Code::Truncated,
    Code::UnsupportedFormat,
    Code::UnknownFeature,
    Code::BadHostId,
    Code::BadGeneration,
    Code::BadMode,
    Code::LimitExceeded,
    Code::BadLength,
    Code::BadSetId,
    Code::BadFamily,
    Code::BadName,
    Code::DuplicateName,
    Code::UndeclaredSet,
    Code::ElementOrder,
    Code::BadPrefix,
    Code::FamilyMismatch,
    Code::ElementOverlap,
    Code::BadRuleIndex,
    Code::BadLayer,
    Code::LayerOrder,
    Code::BadDirection,
    Code::BadAction,
    Code::BadProtocol,
    Code::BadLabel,
    Code::BadMatch,
    Code::BadPorts,
    Code::BadIcmpTypes,
    Code::UnknownKey,
    Code::BadSignature,
    Code::UnexpectedRecord,
];

/// The names of the REJECTED reasons (§17), in the order of their numbers:
/// `CODE_NAMES[n - 1]` is the name of reason `n`.
pub const CODE_NAMES: [&str; 30] = [
    "truncated",
    "unsupported_format",
    "unknown_feature",
    "bad_host_id",
    "bad_generation",
    "bad_mode",
    "limit_exceeded",
    "bad_length",
    "bad_set_id",
    "bad_family",
    "bad_name",
    "duplicate_name",
    "undeclared_set",
    "element_order",
    "bad_prefix",
    "family_mismatch",
    "element_overlap",
    "bad_rule_index",
    "bad_layer",
    "layer_order",
    "bad_direction",
    "bad_action",
    "bad_protocol",
    "bad_label",
    "bad_match",
    "bad_ports",
    "bad_icmp_types",
    "unknown_key",
    "bad_signature",
    "unexpected_record",
];

/// The REJECTED reason of a ruleset code (§17). Exhaustive, so that a new
/// variant fails to compile.
pub const fn reject_number(c: Code) -> u8 {
    match c {
        Code::Truncated => 1,
        Code::UnsupportedFormat => 2,
        Code::UnknownFeature => 3,
        Code::BadHostId => 4,
        Code::BadGeneration => 5,
        Code::BadMode => 6,
        Code::LimitExceeded => 7,
        Code::BadLength => 8,
        Code::BadSetId => 9,
        Code::BadFamily => 10,
        Code::BadName => 11,
        Code::DuplicateName => 12,
        Code::UndeclaredSet => 13,
        Code::ElementOrder => 14,
        Code::BadPrefix => 15,
        Code::FamilyMismatch => 16,
        Code::ElementOverlap => 17,
        Code::BadRuleIndex => 18,
        Code::BadLayer => 19,
        Code::LayerOrder => 20,
        Code::BadDirection => 21,
        Code::BadAction => 22,
        Code::BadProtocol => 23,
        Code::BadLabel => 24,
        Code::BadMatch => 25,
        Code::BadPorts => 26,
        Code::BadIcmpTypes => 27,
        Code::UnknownKey => 28,
        Code::BadSignature => 29,
        Code::UnexpectedRecord => 30,
    }
}

/// Runs the self-check (`selfcheck.rs`), then checks the tables above
/// against each other and against the crate, once.
pub fn check_tables() {
    crate::selfcheck::run();
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        for (i, c) in ALL_CODES.iter().enumerate() {
            oracle!(
                usize::from(reject_number(*c)) == i + 1,
                "rejection number of {c:?} is not {}",
                i + 1
            );
            oracle!(
                CODE_NAMES.get(usize::from(reject_number(*c)) - 1) == Some(&c.as_str()),
                "name of {c:?} is {:?}, not the spec's name of reason {}",
                c.as_str(),
                reject_number(*c)
            );
            oracle!(
                surma_ipc::rejection_number(*c) == reject_number(*c),
                "surma_ipc::rejection_number({c:?}) disagrees with the spec table"
            );
        }
        oracle!(
            surma_ruleset::DEFAULT_LIMITS == SPEC_LIMITS,
            "surma_ruleset::DEFAULT_LIMITS disagrees with spec §20"
        );
        oracle!(
            surma_nft::HELPER_SCHEMA == 1,
            "surma_nft::HELPER_SCHEMA is not the current schema 1 of spec §25"
        );
    });
}

pub const HEADER_LEN: usize = 30;
pub const MAX_MESSAGE: usize = 256;

pub const SZ_RULESET_HEADER: usize = 46;
pub const SZ_SET: usize = 35;
pub const SZ_ELEMENT: usize = 20;
pub const SZ_RULE: usize = 122;

/// The payload size of a request operation code (§19), if it is one.
pub const fn payload_size(code: u8) -> Option<usize> {
    Some(match code {
        0x01 => 18,
        0x02 => 0,
        0x03 => 0,
        0x10 => 46,
        0x11 => 35,
        0x12 => 20,
        0x13 => 122,
        0x14 => 64,
        0x15 => 0,
        0x20 => 1,
        0x21 => 0,
        0x22 => 0,
        _ => return None,
    })
}

pub const OP_HELLO: u8 = 0x01;
pub const OP_PING: u8 = 0x02;
pub const OP_GET_STATUS: u8 = 0x03;
pub const OP_SYNC_BEGIN: u8 = 0x10;
pub const OP_SYNC_SET: u8 = 0x11;
pub const OP_SYNC_ELEMENT: u8 = 0x12;
pub const OP_SYNC_RULE: u8 = 0x13;
pub const OP_SYNC_COMMIT: u8 = 0x14;
pub const OP_SYNC_ABORT: u8 = 0x15;
pub const OP_STARTUP_COMPLETE: u8 = 0x20;
pub const OP_FAILSAFE_ENTER: u8 = 0x21;
pub const OP_FAILSAFE_LEAVE: u8 = 0x22;

pub const ST_OK: u8 = 0;
pub const ST_BAD_MESSAGE: u8 = 1;
pub const ST_BAD_VERSION: u8 = 2;
pub const ST_BAD_OPERATION: u8 = 3;
pub const ST_BAD_FLAGS: u8 = 4;
pub const ST_BAD_SESSION: u8 = 5;
pub const ST_BAD_REQUEST_ID: u8 = 6;
pub const ST_BAD_STATE: u8 = 7;
pub const ST_BAD_LENGTH: u8 = 8;
pub const ST_BAD_PAYLOAD: u8 = 9;
pub const ST_REJECTED: u8 = 10;
pub const ST_UNSUPPORTED: u8 = 11;
pub const ST_APPLY_FAILED: u8 = 12;

pub const BM_TRUNCATED: u8 = 1;
pub const BM_CONTROL_TRUNCATED: u8 = 2;
pub const BM_ANCILLARY_DATA: u8 = 3;
pub const BM_TOO_SHORT: u8 = 4;
pub const BM_TOO_LONG: u8 = 5;
pub const BM_LENGTH_MISMATCH: u8 = 6;

pub const BP_PROTOCOL_VERSION: u8 = 1;
pub const BP_SESSION_ID: u8 = 2;
pub const BP_STARTUP_REASON: u8 = 3;

/// The errno the fake backend reports when it refuses a batch.
pub const REFUSED_ERRNO: u16 = 105;
