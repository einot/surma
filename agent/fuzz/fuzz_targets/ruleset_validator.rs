//! Fuzz target `ruleset_validator` (ADR 0003). The input layout and the oracles are in
//! `surma_fuzz_harness::ruleset_validator` (docs/linux-agent-security-spec.md §16-§24).
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    surma_fuzz_harness::ruleset_validator(data);
});
