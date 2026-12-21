//! Fuzz target `nft_acks` (ADR 0003). The input layout and the oracles are in
//! `surma_fuzz_harness::nft_acks` (docs/linux-agent-security-spec.md §25; ADR 0002).
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    surma_fuzz_harness::nft_acks(data);
});
