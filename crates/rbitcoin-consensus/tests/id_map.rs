use rbitcoin_consensus::id_map::*;
use rbitcoin_primitives::Fk;
use std::collections::HashSet;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};

fn legacy_fnv1a(chunks: &[&[u8]]) -> u64 {
    let mut h = 0u64;
    for chunk in chunks {
        for &b in *chunk {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

#[test]
fn txid_hasher_is_keyed_and_distinguishes_all_bytes() {
    let mut base = [0u8; 32];
    base[..8].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    let hash_bytes = |b: &[u8]| {
        let mut h = TxidHasher::default();
        h.write(b);
        h.finish()
    };
    let base_hash = hash_bytes(&base);
    assert_eq!(
        base_hash,
        hash_bytes(&base),
        "same input must hash deterministically within a process"
    );
    assert_ne!(
        base_hash, 0x0102_0304_0506_0708,
        "hasher must be keyed rather than returning the raw 8-byte prefix"
    );
    assert_ne!(
        base_hash,
        bitcoin::hashes::siphash24::Hash::hash_to_u64_with_keys(0, 0, &base),
        "hasher must use a non-zero process key"
    );
    for idx in 0..32 {
        let mut tweaked = base;
        tweaked[idx] ^= 1;
        assert_ne!(
            base_hash,
            hash_bytes(&tweaked),
            "flipping byte {idx} must change TxidHasher output"
        );
    }

    let mut other = base;
    other[31] = 1;
    let mut m = IdMap::default();
    m.insert(base, (Fk(1), (0, 1)));
    m.insert(other, (Fk(2), (0, 1)));
    assert_eq!(m.get(&base).map(|v| v.0), Some(Fk(1)));
    assert_eq!(m.get(&other).map(|v| v.0), Some(Fk(2)));
}

#[test]
fn sip_hasher_is_invariant_across_write_chunk_boundaries() {
    let data: Vec<u8> = (0u8..37).collect();
    let mut whole = TxidHasher::default();
    whole.write(&data);
    let expect = whole.finish();

    let mut split_1 = TxidHasher::default();
    for b in &data {
        split_1.write(std::slice::from_ref(b));
    }
    assert_eq!(split_1.finish(), expect);

    let mut split_mixed = TxidHasher::default();
    split_mixed.write(&data[..3]);
    split_mixed.write(&data[3..11]);
    split_mixed.write(&data[11..19]);
    split_mixed.write(&data[19..24]);
    split_mixed.write(&data[24..]);
    assert_eq!(split_mixed.finish(), expect);

    // Calling finish() must not mutate state for subsequent inspection.
    assert_eq!(split_mixed.finish(), expect);
}

#[test]
fn outpoint_hasher_is_keyed_and_mixes_txid_vout_and_u64_u32_keys() {
    let mut prefix = [0u8; 32];
    prefix[..8].copy_from_slice(&0x1111_2222_3333_4444u64.to_le_bytes());
    let mut other = prefix;
    other[8] = 0xaa;
    let mut tail = prefix;
    tail[31] = 0x55;

    let vout_le = 0u32.to_ne_bytes();
    let mut combined = Vec::with_capacity(36);
    combined.extend_from_slice(&prefix);
    combined.extend_from_slice(&vout_le);

    let mut h_op = OutPointHasher::default();
    h_op.write(&prefix);
    h_op.write(&vout_le);
    let op_digest = h_op.finish();

    let mut h_tx = TxidHasher::default();
    h_tx.write(&combined);
    assert_eq!(
        op_digest,
        h_tx.finish(),
        "OutPointHasher and TxidHasher must share the same keyed SipHash-2-4"
    );
    assert_ne!(
        op_digest,
        legacy_fnv1a(&[&prefix, &vout_le]),
        "OutPointHasher must not use the old unseeded FNV-1a loop"
    );
    assert_ne!(
        op_digest,
        bitcoin::hashes::siphash24::Hash::hash_to_u64_with_keys(0, 0, &combined),
        "OutPointHasher must use a non-zero process key"
    );

    let build = BuildHasherDefault::<OutPointHasher>::default();
    let hash_of = |txid: [u8; 32], vout: u32| build.hash_one((txid, vout));
    assert_ne!(hash_of(prefix, 0), hash_of(prefix, 1));
    assert_ne!(hash_of(prefix, 0), hash_of(other, 0));
    assert_ne!(hash_of(prefix, 0), hash_of(tail, 0));

    let mut h_pair_a = OutPointHasher::default();
    h_pair_a.write_u64(42);
    h_pair_a.write_u32(0);
    let mut h_pair_b = OutPointHasher::default();
    h_pair_b.write_u64(42);
    h_pair_b.write_u32(1);
    assert_ne!(h_pair_a.finish(), h_pair_b.finish());

    let mut s: OutPointSet = HashSet::with_hasher(BuildHasherDefault::default());
    assert!(s.insert((prefix, 0)));
    assert!(s.insert((prefix, 1)));
    assert!(s.insert((other, 0)));
    assert!(s.insert((tail, 0)));
    assert_eq!(s.len(), 4);
}
