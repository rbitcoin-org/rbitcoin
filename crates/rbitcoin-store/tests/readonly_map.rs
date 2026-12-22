use crate::testutil::tmp;
use rbitcoin_store::error::StoreError;
use rbitcoin_store::readonly_map::*;

#[test]
fn map_prefix_excludes_file_tail() {
    let dir = tmp("romap");
    let path = dir.join("t.bin");
    let mut body = vec![0u8; 64];
    body[0..4].copy_from_slice(b"HEAD");
    body[32..36].copy_from_slice(b"OCC!");
    body[48..52].copy_from_slice(b"TAIL");
    std::fs::write(&path, &body).unwrap();
    let map = ReadonlyMap::map_prefix(&path, 40).unwrap();
    let b = map.as_file_bytes();
    assert_eq!(b.len(), 40);
    assert_eq!(&b[0..4], b"HEAD");
    assert_eq!(&b[32..36], b"OCC!");
    assert!(!b.windows(4).any(|w| w == b"TAIL"));
    assert!(!map.as_ptr().is_null());
    assert_eq!(map.map_len(), 40);
    let mut ranged = map;
    ranged.set_fingerprint_range(0, 40).unwrap();
    assert!(ranged.set_fingerprint_range(1, 40).is_err());
}

#[test]
fn map_prefix_longer_than_file_is_corrupt() {
    let dir = tmp("romap");
    let path = dir.join("short.bin");
    std::fs::write(&path, b"abcd").unwrap();
    match ReadonlyMap::map_prefix(&path, 16) {
        Err(StoreError::Corrupt(m)) => assert_eq!(m, "mapped file truncated"),
        other => panic!("expected truncated, got {other:?}"),
    }
}
