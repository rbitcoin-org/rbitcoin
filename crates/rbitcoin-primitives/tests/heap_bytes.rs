use rbitcoin_primitives::heap_bytes::hash_table_bytes;
use std::collections::HashMap;

/// A map's allocation from its capacity: hashbrown's buckets (the next power
/// of two over 8/7 of the capacity, or capacity + 1 below 8), one entry and
/// one control byte each, plus one control group.
#[test]
fn hash_table_bytes_reads_the_bucket_count_back_from_capacity() {
    let m: HashMap<u64, u64> = HashMap::with_capacity(1000);
    assert_eq!(m.capacity(), 1792);
    assert_eq!(hash_table_bytes::<u64, u64>(m.capacity()), 2048 * 17 + 16);

    let small: HashMap<[u8; 32], u64> = HashMap::with_capacity(3);
    assert_eq!(small.capacity(), 3);
    assert_eq!(
        hash_table_bytes::<[u8; 32], u64>(small.capacity()),
        4 * 41 + 16
    );

    assert_eq!(hash_table_bytes::<u64, u64>(0), 0);

    // Neighborhood of hashbrown's <8 vs 8/7 bucket rule. Capacity 1 is
    // `+ 1` not `* 1`; 15 is `* 8 / 7` not `+ 8 / 7`.
    assert_eq!(hash_table_bytes::<u64, u64>(1), 2 * 17 + 16);
    assert_eq!(hash_table_bytes::<u64, u64>(4), 8 * 17 + 16);
    assert_eq!(hash_table_bytes::<u64, u64>(15), 32 * 17 + 16);
}
