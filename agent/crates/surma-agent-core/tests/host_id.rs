//! The host ID that `surma-host-id` creates, and its text (ADR 0005 D8; ADR
//! 0004 D4, `host-id`; RFC 9562, version 4).

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use surma_agent_core::{host_id_from_random, host_id_text, parse_host_id};

/// The whole text of the ID made from `random`.
fn text_is(random: [u8; 16], want: &[u8; 37]) {
    let text = host_id_text(&host_id_from_random(random));
    assert_eq!(
        text,
        *want,
        "random {random:02x?}: {:?}",
        String::from_utf8_lossy(&text)
    );
}

#[test]
fn host_id_text_of_random_bytes() {
    text_is([0x00; 16], b"00000000-0000-4000-8000-000000000000\n");
    text_is([0xff; 16], b"ffffffff-ffff-4fff-bfff-ffffffffffff\n");
    text_is(
        0x0011_2233_4455_6677_8899_aabb_ccdd_eeff_u128.to_be_bytes(),
        b"00112233-4455-4677-8899-aabbccddeeff\n",
    );
    // RFC 9562, A.3.
    text_is(
        0x9191_08f7_52d1_3320_5bac_f847_db41_48a8_u128.to_be_bytes(),
        b"919108f7-52d1-4320-9bac-f847db4148a8\n",
    );
}

/// Every bit but the four of the version and the two of the variant is taken
/// from the random bytes; those six are fixed. The text of each result reads
/// back as the same ID.
#[test]
fn every_random_bit_but_version_and_variant_is_kept() {
    let mut replaced = 0;
    for bit in 0..128_usize {
        let (byte, mask) = (bit / 8, 1_u8 << (bit % 8));
        let mut random = [0_u8; 16];
        random[byte] = mask;

        let mut want = [0_u8; 16];
        want[6] = 0x40;
        want[8] = 0x80;
        if (byte == 6 && mask & 0xf0 != 0) || (byte == 8 && mask & 0xc0 != 0) {
            replaced += 1;
        } else {
            want[byte] |= mask;
        }

        let id = host_id_from_random(random);
        assert_eq!(id, want, "byte {byte}, mask {mask:#04x}");
        assert_eq!(
            parse_host_id(&host_id_text(&id)),
            Some(id),
            "byte {byte}, mask {mask:#04x}"
        );
    }
    assert_eq!(replaced, 6);
}

/// `host_id_text` only writes: an ID that is not version 4 keeps its bits.
#[test]
fn host_id_text_changes_no_bits() {
    let id = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210_u128.to_be_bytes();
    assert_eq!(
        host_id_text(&id),
        *b"01234567-89ab-cdef-fedc-ba9876543210\n"
    );
}
