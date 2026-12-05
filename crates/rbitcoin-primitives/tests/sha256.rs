use bitcoin_hashes::{sha256 as bh_sha256, sha256d as bh_sha256d, Hash, HashEngine};
use rbitcoin_primitives::sha256::{
    compress_blocks_scalar, sha256, sha256_32, sha256_64, sha256d, sha256d_64, Sha256Engine,
    SHA256_IV, TAP_BRANCH_MIDSTATE, TAP_LEAF_MIDSTATE, TAP_SIGHASH_MIDSTATE, TAP_TWEAK_MIDSTATE,
};

#[test]
fn sha256_matches_bitcoin_hashes_across_block_boundaries() {
    let lengths = [
        0usize, 1, 2, 31, 32, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 255, 256, 1024,
        4099,
    ];
    for len in lengths {
        let data: Vec<u8> = (0..len)
            .map(|i| (i.wrapping_mul(37).wrapping_add(13)) as u8)
            .collect();
        let expected = bh_sha256::Hash::hash(&data).to_byte_array();
        let expected_d = bh_sha256d::Hash::hash(&data).to_byte_array();
        assert_eq!(sha256(&data), expected, "sha256 len={len}");
        assert_eq!(sha256d(&data), expected_d, "sha256d len={len}");

        // Streaming across odd chunk splits must match one-shot.
        let mut eng = Sha256Engine::new();
        let mut off = 0;
        let mut step = 1;
        while off < data.len() {
            let end = (off + step).min(data.len());
            eng.input(&data[off..end]);
            off = end;
            step = (step * 7 + 3) % 73 + 1;
        }
        assert_eq!(eng.clone().finish(), expected, "stream sha256 len={len}");
        assert_eq!(eng.finish_double(), expected_d, "stream sha256d len={len}");
    }
}

#[test]
fn specialized_fixed_length_hashes_match_bitcoin_hashes() {
    let mut b32 = [0u8; 32];
    for (i, byte) in b32.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(19).wrapping_add(5);
    }
    assert_eq!(sha256_32(&b32), bh_sha256::Hash::hash(&b32).to_byte_array());

    let mut b64 = [0u8; 64];
    for (i, byte) in b64.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(29).wrapping_add(7);
    }
    assert_eq!(sha256_64(&b64), bh_sha256::Hash::hash(&b64).to_byte_array());
    assert_eq!(
        sha256d_64(&b64),
        bh_sha256d::Hash::hash(&b64).to_byte_array()
    );
}

#[test]
fn scalar_compress_matches_dispatch_compress() {
    let blocks: Vec<[u8; 64]> = (0..5)
        .map(|k| {
            let mut blk = [0u8; 64];
            for (i, b) in blk.iter_mut().enumerate() {
                *b = ((k * 64 + i) as u8).wrapping_mul(11).wrapping_add(3);
            }
            blk
        })
        .collect();
    let mut scalar_state = SHA256_IV;
    compress_blocks_scalar(&mut scalar_state, &blocks);

    let mut flat = Vec::with_capacity(blocks.len() * 64);
    for b in &blocks {
        flat.extend_from_slice(b);
    }
    // Feed the exact same blocks plus one padding block to verify final digest parity.
    let mut pad = [0u8; 64];
    pad[0] = 0x80;
    let bit_len = (flat.len() as u64) * 8;
    pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress_blocks_scalar(&mut scalar_state, &[pad]);
    let mut scalar_digest = [0u8; 32];
    for (chunk, word) in scalar_digest
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(scalar_state)
    {
        *chunk = word.to_be_bytes();
    }
    assert_eq!(scalar_digest, sha256(&flat));
    assert_eq!(scalar_digest, bh_sha256::Hash::hash(&flat).to_byte_array());
}

#[test]
fn bip341_tagged_midstates_match_reference() {
    let cases: &[(&[u8], [u32; 8])] = &[
        (b"TapSighash", TAP_SIGHASH_MIDSTATE),
        (b"TapLeaf", TAP_LEAF_MIDSTATE),
        (b"TapBranch", TAP_BRANCH_MIDSTATE),
        (b"TapTweak", TAP_TWEAK_MIDSTATE),
    ];
    let payload = b"bitcoin taproot midstate verification payload";
    for &(tag, midstate) in cases {
        let tag_hash = bh_sha256::Hash::hash(tag).to_byte_array();
        let mut ref_eng = bh_sha256::Hash::engine();
        ref_eng.input(&tag_hash);
        ref_eng.input(&tag_hash);
        ref_eng.input(payload);
        let expected = bh_sha256::Hash::from_engine(ref_eng).to_byte_array();

        let mut fast = Sha256Engine::from_midstate(midstate, 64);
        fast.input(payload);
        assert_eq!(
            fast.finish(),
            expected,
            "tag={}",
            String::from_utf8_lossy(tag)
        );
    }
}

#[test]
fn sha256_engine_io_write_matches_input() {
    use std::io::Write;
    let mut eng = Sha256Engine::new();
    eng.write_all(b"hello ").unwrap();
    eng.write_all(b"bitcoin").unwrap();
    eng.flush().unwrap();
    assert_eq!(
        eng.finish(),
        bh_sha256::Hash::hash(b"hello bitcoin").to_byte_array()
    );
}

#[test]
fn sha256_engine_compact_size_matches_wire_encoding() {
    let cases: &[(u64, &[u8])] = &[
        (0, &[0x00]),
        (252, &[0xfc]),
        (253, &[0xfd, 0xfd, 0x00]),
        (0xffff, &[0xfd, 0xff, 0xff]),
        (0x1_0000, &[0xfe, 0x00, 0x00, 0x01, 0x00]),
        (0xffff_ffff, &[0xfe, 0xff, 0xff, 0xff, 0xff]),
        (
            0x1_0000_0000,
            &[0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
        ),
    ];
    for &(n, expected_wire) in cases {
        let mut eng = Sha256Engine::new();
        eng.input_compact_size(n);
        assert_eq!(eng.finish(), sha256(expected_wire), "compact_size n={n}");
    }
}

#[test]
#[should_panic(expected = "64-byte")]
fn from_midstate_panics_on_unaligned_length() {
    let _ = Sha256Engine::from_midstate(SHA256_IV, 1);
}
