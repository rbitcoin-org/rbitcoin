use crate::testutil::tmp;
use rbitcoin_store::binary_fuse8::{BinaryFuse8, Fingerprints};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::fuse8_filter::*;

fn v2_payload(
    seed: u64,
    seg_len: u32,
    mask: u32,
    count_len: u32,
    fp_len: u64,
    body_fp: usize,
) -> Vec<u8> {
    let mut payload = vec![0u8; 28 + body_fp];
    payload[0..8].copy_from_slice(&seed.to_le_bytes());
    payload[8..12].copy_from_slice(&seg_len.to_le_bytes());
    payload[12..16].copy_from_slice(&mask.to_le_bytes());
    payload[16..20].copy_from_slice(&count_len.to_le_bytes());
    payload[20..28].copy_from_slice(&fp_len.to_le_bytes());
    payload
}

#[test]
fn v2_geometry_parsing_and_bounds_errors() {
    let exact = v2_payload(0x0807_0605_0403_0201, 4, 3, 4, 12, 12);
    let geo = parse_v2_geometry(&exact).unwrap();
    assert_eq!(
        (
            geo.seed,
            geo.segment_length,
            geo.segment_length_mask,
            geo.segment_count_length,
            geo.fp_off,
            geo.fp_len,
        ),
        (0x0807_0605_0403_0201, 4, 3, 4, 28, 12)
    );
    assert!(matches!(
        parse_v2_geometry(&exact[..27]),
        Err(StoreError::Corrupt(msg)) if msg.contains("short")
    ));

    let non_mult = v2_payload(0, 4, 3, 6, 14, 14);
    for (payload, needle) in [
        (non_mult.clone(), "multiple"),
        (v2_payload(0, 4, 3, 0, 8, 8), "multiple"),
        (v2_payload(0, 6, 5, 1, 13, 13), "power of two"),
        (v2_payload(0, 4, 3, 4, 11, 11), "shorter"),
        (v2_payload(0, 4, 3, 4, 5, 5), "shorter"),
    ] {
        assert!(
            matches!(parse_v2_geometry(&payload), Err(StoreError::Corrupt(m)) if m.contains(needle)),
            "expected Corrupt({needle})"
        );
    }

    let dir = tmp("fuse8");
    let path = dir.join("geom.fuse8");
    let mut raw = Vec::from(*MAGIC);
    raw.extend_from_slice(&VERSION_V2.to_le_bytes());
    raw.extend_from_slice(&(non_mult.len() as u64).to_le_bytes());
    raw.extend_from_slice(&non_mult);
    std::fs::write(&path, &raw).unwrap();
    assert!(matches!(open_file(&path), Err(StoreError::Corrupt(_))));
    let _ = std::fs::remove_dir_all(&dir);
}

fn decode_body(payload: &[u8]) -> Result<BinaryFuse8, StoreError> {
    let geo = parse_v2_geometry(payload)?;
    let fingerprints = Fingerprints::Heap(
        payload[geo.fp_off..geo.fp_off + geo.fp_len]
            .to_vec()
            .into_boxed_slice(),
    );
    Ok(BinaryFuse8 {
        seed: geo.seed,
        segment_length: geo.segment_length,
        segment_length_mask: geo.segment_length_mask,
        segment_count_length: geo.segment_count_length,
        fingerprints,
    })
}

#[test]
fn decode_body_rejects_invalid_and_truncated_payloads() {
    assert!(decode_body(&[0u8; 10]).is_err());
    for bad in [
        v2_payload(1, 64, 63, 64, 600 * 1024 * 1024, 0),
        v2_payload(7, 64, 63, 64, 8, 3),
        v2_payload(1, 0, 0, 0, 0, 0),
        v2_payload(1, 64, 0, 64, 0, 0),
    ] {
        assert!(decode_body(&bad).is_err());
    }
    let below_geo = v2_payload(1, 64, 63, 64 * 156, 8, 8);
    assert!(matches!(
        decode_body(&below_geo),
        Err(StoreError::Corrupt(m)) if m.contains("hash geometry")
    ));
    let ok = BinaryFuse8::try_from_keys(&[1u64, 2, 3]).unwrap();
    decode_body(&encode_body(&ok)).expect("honest filter must still decode");
}

#[test]
fn no_false_negatives_and_roundtrip() {
    let keys: Vec<u64> = (0..10_000u64)
        .map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(7))
        .collect();
    let f = SealedFuse8::build(&keys).unwrap();
    for &k in &keys {
        assert!(f.contains(k), "FN on {k}");
    }
    let dir = tmp("fuse8");
    let path = dir.join("seg.fuse8");
    f.write_to(&path).unwrap();
    let f2 = SealedFuse8::read_from(&path).unwrap();
    assert_eq!(
        f2.fingerprint_heap_bytes(),
        0,
        "open_file must map fingerprints, not copy them"
    );
    assert_eq!(f2.fingerprint_bytes(), f.fingerprint_bytes());
    for &k in &keys {
        assert!(f2.contains(k));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_file_rejects_empty_bad_header_and_corrupt_v2_bodies() {
    let empty = SealedFuse8::build(&[]).unwrap();
    assert!(empty.contains(0) && empty.fingerprint_bytes() > 0);

    let dir = tmp("fuse8");
    let empty_path = dir.join("empty.fuse8");
    std::fs::write(&empty_path, b"").unwrap();
    assert!(matches!(
        SealedFuse8::read_from(&empty_path),
        Err(StoreError::Corrupt(m)) if m == "fuse8 file empty"
    ));

    let mut bad_ver = Vec::from(*MAGIC);
    bad_ver.extend_from_slice(&99u32.to_le_bytes());
    bad_ver.extend_from_slice(&0u64.to_le_bytes());

    let mut short_v2 = Vec::from(*MAGIC);
    short_v2.extend_from_slice(&VERSION_V2.to_le_bytes());
    short_v2.extend_from_slice(&4u64.to_le_bytes());
    short_v2.extend_from_slice(&[0u8; 4]);

    let mut wrap_v2 = Vec::from(*MAGIC);
    wrap_v2.extend_from_slice(&VERSION_V2.to_le_bytes());
    wrap_v2.extend_from_slice(&u64::MAX.to_le_bytes());

    for (name, bytes, needle) in [
        (
            "bad-v1.fuse8",
            b"XXXX\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".as_slice(),
            "",
        ),
        (
            "bad-v2.fuse8",
            b"XXXX\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".as_slice(),
            "",
        ),
        ("v99.fuse8", bad_ver.as_slice(), ""),
        ("shortv2.fuse8", short_v2.as_slice(), "unreadable"),
        ("wrapv2.fuse8", wrap_v2.as_slice(), "unreadable"),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        assert!(
            matches!(open_file(&path), Err(StoreError::Corrupt(m)) if m.contains(needle)),
            "{name}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fuse_key_exact_v2_serialization_and_mapped_write_refusal() {
    let m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(1));
    assert_eq!(fuse_key_from_mixed(&m), 2_314_885_668_798_488_672);
    assert_eq!(fuse_key_from_mixed(&[0u8; 32]), 0);

    let dir = tmp("fuse8-exact");
    let rt_path = dir.join("rt.fuse8");
    let gate = SealedFuse8::build(&[10u64, 20, 30, 40, 50]).unwrap();
    assert!(gate.fingerprint_bytes() > 0 && gate.contains(10) && gate.contains(50));
    gate.write_to(&rt_path).unwrap();
    let g = open_file(&rt_path).unwrap();
    assert!(g.contains(10) && g.contains(50));

    let exact_path = dir.join("exact.fuse8");
    let keys: Vec<u64> = (1..=500u64)
        .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15))
        .collect();
    let gate = SealedFuse8::build(&keys).unwrap();
    gate.write_to(&exact_path).unwrap();
    let body = encode_body(&gate.filter);
    let mut expected = Vec::with_capacity(16 + body.len());
    expected.extend_from_slice(MAGIC);
    expected.extend_from_slice(&VERSION_V2.to_le_bytes());
    expected.extend_from_slice(&(body.len() as u64).to_le_bytes());
    expected.extend_from_slice(&body);
    assert_eq!(std::fs::read(&exact_path).unwrap(), expected);

    let seg = dir.join("seg.fuse8");
    let copy = dir.join("copy.fuse8");
    SealedFuse8::build(&[1u64, 2, 3])
        .unwrap()
        .write_to(&seg)
        .unwrap();
    let before = std::fs::read(&seg).unwrap();
    let mapped = SealedFuse8::read_from(&seg).unwrap();
    assert!(mapped.write_to(&copy).is_err() && mapped.write_to(&seg).is_err());
    assert_eq!(std::fs::read(&seg).unwrap(), before);
    assert!(SealedFuse8::read_from(&seg).unwrap().contains(2));
    let _ = std::fs::remove_dir_all(&dir);
}
