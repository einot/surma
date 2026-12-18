//! The numeric tables of the wire format, checked against the spec: operation
//! codes and payload sizes (§19 "Operation codes and payloads", §17 "Operation
//! codes"), status codes (§17 "Status codes"), the REJECTED numbers (§17), the
//! constants of §17/§18/§19, and the value encodings of `TableState` and
//! `StartupReason` (§19 Status, §42, agent.proto). This file is the only place
//! that checks the numeric values of `Operation::code()` and
//! `rejection_number()`, and the place that checks the numbers
//! `StatusCode::code()` returns directly against the spec's literal numbers;
//! `common.rs` and `framing.rs` call `StatusCode::code()` only to compare it
//! with a response's status byte and with the `ST_*` constants of `common.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use surma_ipc::ruleset::Code;
use surma_ipc::{
    COMMIT_RESULT_SIZE, ERROR_OPERATION, HEADER_SIZE, MAX_IPC_MESSAGE, Operation, PROTOCOL_VERSION,
    RESPONSE_BIT, RESPONSE_STATUS_SIZE, STATUS_SIZE, StartupReason, StatusCode, TableState,
    rejection_number,
};

#[test]
fn constants_have_the_spec_values() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(HEADER_SIZE, 30);
    assert_eq!(MAX_IPC_MESSAGE, 256);
    assert_eq!(RESPONSE_STATUS_SIZE, 4);
    assert_eq!(STATUS_SIZE, 81);
    assert_eq!(HEADER_SIZE + RESPONSE_STATUS_SIZE + STATUS_SIZE, 115);
    const {
        assert!(HEADER_SIZE + RESPONSE_STATUS_SIZE + STATUS_SIZE <= MAX_IPC_MESSAGE);
    };
    assert_eq!(COMMIT_RESULT_SIZE, 40);
    assert_eq!(RESPONSE_BIT, 0x80);
    assert_eq!(ERROR_OPERATION, 0xFF);
}

/// The table of spec §19: (operation, code, request payload size).
fn operations() -> [(Operation, u8, usize); 12] {
    [
        (Operation::Hello, 0x01, 18),
        (Operation::Ping, 0x02, 0),
        (Operation::GetStatus, 0x03, 0),
        (Operation::SyncBegin, 0x10, 46),
        (Operation::SyncSet, 0x11, 35),
        (Operation::SyncElement, 0x12, 20),
        (Operation::SyncRule, 0x13, 122),
        (Operation::SyncCommit, 0x14, 64),
        (Operation::SyncAbort, 0x15, 0),
        (Operation::StartupComplete, 0x20, 1),
        (Operation::FailsafeEnter, 0x21, 0),
        (Operation::FailsafeLeave, 0x22, 0),
    ]
}

#[test]
fn operation_codes_response_codes_and_payload_sizes_match_the_spec_table() {
    for (op, code, size) in operations() {
        assert_eq!(op.code(), code, "{op:?}");
        assert_eq!(op.response_code(), code | 0x80, "{op:?}");
        assert_eq!(op.payload_size(), size, "{op:?}");
        assert_eq!(Operation::from_code(code), Some(op), "{op:?}");
    }
}

#[test]
fn from_code_accepts_exactly_the_twelve_request_codes() {
    let mut accepted = 0;
    for b in 0..=255u8 {
        let known = operations().iter().any(|(_, c, _)| *c == b);
        match Operation::from_code(b) {
            Some(op) => {
                assert!(known, "{b:#04x} accepted as {op:?}");
                accepted += 1;
            }
            None => assert!(!known, "{b:#04x} is a request code"),
        }
    }
    assert_eq!(accepted, 12);
    // 0x00 is never valid, 0x7F never assigned, response codes and 0xFF are
    // not request codes (§17 "Operation codes").
    assert_eq!(Operation::from_code(0x00), None);
    assert_eq!(Operation::from_code(0x7f), None);
    assert_eq!(Operation::from_code(0xff), None);
    assert_eq!(Operation::from_code(0x82), None);
}

#[test]
fn status_codes_match_the_spec_table() {
    let table = [
        (StatusCode::Ok, 0u8),
        (StatusCode::BadMessage, 1),
        (StatusCode::BadVersion, 2),
        (StatusCode::BadOperation, 3),
        (StatusCode::BadFlags, 4),
        (StatusCode::BadSession, 5),
        (StatusCode::BadRequestId, 6),
        (StatusCode::BadState, 7),
        (StatusCode::BadLength, 8),
        (StatusCode::BadPayload, 9),
        (StatusCode::Rejected, 10),
        (StatusCode::Unsupported, 11),
        (StatusCode::ApplyFailed, 12),
    ];
    for (s, v) in table {
        assert_eq!(s.code(), v, "{s:?}");
    }
}

#[test]
fn table_state_and_startup_reason_values_match_the_spec() {
    // §19 Status: PRESENT = 1, ABSENT = 2, SCHEMA_OUTDATED = 3.
    assert_eq!(TableState::Present as u8, 1);
    assert_eq!(TableState::Absent as u8, 2);
    assert_eq!(TableState::SchemaOutdated as u8, 3);
    // §19 StartupComplete: NO_RULESET = 1, RULESET_INVALID = 2.
    assert_eq!(StartupReason::NoRuleset as u8, 1);
    assert_eq!(StartupReason::RulesetInvalid as u8, 2);
}

#[test]
fn rejection_numbers_match_the_spec_table_for_all_30_codes() {
    // §17, read column by column: 1-10, 11-20, 21-30.
    let table: [(Code, &str, u8); 30] = [
        (Code::Truncated, "truncated", 1),
        (Code::UnsupportedFormat, "unsupported_format", 2),
        (Code::UnknownFeature, "unknown_feature", 3),
        (Code::BadHostId, "bad_host_id", 4),
        (Code::BadGeneration, "bad_generation", 5),
        (Code::BadMode, "bad_mode", 6),
        (Code::LimitExceeded, "limit_exceeded", 7),
        (Code::BadLength, "bad_length", 8),
        (Code::BadSetId, "bad_set_id", 9),
        (Code::BadFamily, "bad_family", 10),
        (Code::BadName, "bad_name", 11),
        (Code::DuplicateName, "duplicate_name", 12),
        (Code::UndeclaredSet, "undeclared_set", 13),
        (Code::ElementOrder, "element_order", 14),
        (Code::BadPrefix, "bad_prefix", 15),
        (Code::FamilyMismatch, "family_mismatch", 16),
        (Code::ElementOverlap, "element_overlap", 17),
        (Code::BadRuleIndex, "bad_rule_index", 18),
        (Code::BadLayer, "bad_layer", 19),
        (Code::LayerOrder, "layer_order", 20),
        (Code::BadDirection, "bad_direction", 21),
        (Code::BadAction, "bad_action", 22),
        (Code::BadProtocol, "bad_protocol", 23),
        (Code::BadLabel, "bad_label", 24),
        (Code::BadMatch, "bad_match", 25),
        (Code::BadPorts, "bad_ports", 26),
        (Code::BadIcmpTypes, "bad_icmp_types", 27),
        (Code::UnknownKey, "unknown_key", 28),
        (Code::BadSignature, "bad_signature", 29),
        (Code::UnexpectedRecord, "unexpected_record", 30),
    ];
    for (code, name, number) in table {
        // The names are those used by the shared vectors.
        assert_eq!(code.as_str(), name);
        assert_eq!(rejection_number(code), number, "{name}");
    }
}
