//! Fuzz target `ruleset_verify` (ADR 0003). The input layout and the oracles are in
//! `surma_fuzz_harness::ruleset_verify` (docs/linux-agent-security-spec.md §16-§24).
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    surma_fuzz_harness::ruleset_verify(data);
});
