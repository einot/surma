//! Fuzz target `nft_marker` (ADR 0003). The input layout and the oracles are in
//! `surma_fuzz_harness::nft_marker` (docs/linux-agent-security-spec.md §25, §42; ADR 0002).
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    surma_fuzz_harness::nft_marker(data);
});
