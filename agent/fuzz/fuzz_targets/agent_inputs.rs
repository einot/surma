//! Fuzz target `agent_inputs` (ADR 0003 D4). The input layout and the oracles are in
//! `surma_fuzz_harness::agent_inputs` (ADR 0004 D4).
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    surma_fuzz_harness::agent_inputs(data);
});
