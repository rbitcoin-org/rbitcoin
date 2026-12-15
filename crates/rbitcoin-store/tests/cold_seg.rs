use rbitcoin_primitives::{Fk, TableKind};
use rbitcoin_store::cold_seg::{
    decode_input_frame, encode_input_frame, manifest_path, seg_file_name, tail_file_name,
    ColdCodec, ColdManifest, ColdSegment, ColdStore, ManifestSegEntry, COLD_FRAME_TARGET_BYTES,
    DEFAULT_FRAME_CACHE_CAP, FLAG_XOR_SECRET,
};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::input::{InputEdge, FK_LIMIT, VOUT_LIMIT};
use rbitcoin_store::store_secret::StoreSecret;
use rbitcoin_store::testutil::TempDir;

#[test]
fn cold_seg_raw_bytes_round_trip_and_random_access() {
    let dir = TempDir::new().expect("tempdir");
    let cold_dir = dir.path().join("txstat.cold");
    // 20,000 fixed 8-byte rows (~160 KiB -> 3 frames of ~64 KiB each).
    let rows_per_frame = COLD_FRAME_TARGET_BYTES / 8;
    let total_rows = rows_per_frame * 2 + 3_500;
    let mut frames = Vec::new();
    let mut expected = Vec::with_capacity(total_rows);
    let mut cur_fk = 1u64;
    while (cur_fk as usize) <= total_rows {
        let count = (total_rows - (cur_fk as usize - 1)).min(rows_per_frame);
        let mut raw = Vec::with_capacity(count * 8);
        for j in 0..count {
            let fk = cur_fk + j as u64;
            // Realistic low-entropy txstat-like cell: small fee/base/wit ULEBs.
            let cell = [
                ((fk % 250) as u8).max(1),
                ((fk / 250) % 128) as u8,
                100,
                0,
                0,
                0,
                0,
                0,
            ];
            raw.extend_from_slice(&cell);
            expected.push(cell);
        }
        frames.push((cur_fk, raw));
        cur_fk += count as u64;
    }
    let last_fk = total_rows as u64;
    let seg = ColdSegment::write_frames(
        &cold_dir,
        1,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        1,
        last_fk,
        &frames,
        None,
    )
    .expect("write raw segment");
    assert_eq!(seg.frames.len(), 3);
    assert_eq!(seg.flags, 0);
    let file_len = std::fs::metadata(&seg.path).expect("seg meta").len();
    assert!(
        file_len < (total_rows * 8) as u64 / 2,
        "expected strong compression: file_len={file_len} raw={}",
        total_rows * 8
    );

    let reopened = ColdSegment::open(seg.path.clone(), 1, TableKind::TxStat, 1, last_fk, false)
        .expect("reopen raw segment");
    assert_eq!(reopened.frames, seg.frames);
    assert!(reopened.find_frame(0).is_none());
    assert!(reopened.find_frame(last_fk + 1).is_none());

    for probe in [
        1u64,
        2,
        rows_per_frame as u64,
        rows_per_frame as u64 + 1,
        (rows_per_frame * 2) as u64,
        (rows_per_frame * 2) as u64 + 1,
        last_fk,
    ] {
        let (fidx, f_first, f_last) = reopened.find_frame(probe).expect("frame found");
        assert!(probe >= f_first && probe <= f_last);
        let raw = reopened.read_frame(fidx, None).expect("read frame");
        let off = (probe - f_first) as usize * 8;
        assert_eq!(&raw[off..off + 8], &expected[(probe - 1) as usize]);
    }
}

#[test]
fn cold_seg_input_delta_v1_round_trip_all_edge_shapes() {
    let first_fk = 100u64;
    let e0 = vec![InputEdge::coinbase()];
    let e1: Vec<InputEdge> = Vec::new(); // unstamped sentinel (None)
    let e2 = vec![
        InputEdge {
            parent: Fk(99),
            vout: 0,
        },
        InputEdge {
            parent: Fk(99),
            vout: 1,
        },
        InputEdge {
            parent: Fk(50),
            vout: 12,
        },
        InputEdge {
            parent: Fk(95),
            vout: VOUT_LIMIT - 1,
        },
    ];
    let e3 = vec![
        InputEdge {
            parent: Fk(1),
            vout: 0,
        },
        InputEdge {
            parent: Fk(FK_LIMIT - 1),
            vout: 7,
        },
        InputEdge {
            parent: Fk(first_fk + 3),
            vout: 2,
        },
    ];
    let rows: Vec<Option<&[InputEdge]>> = vec![
        Some(e0.as_slice()),
        None,
        Some(e2.as_slice()),
        Some(e3.as_slice()),
    ];
    let _ = e1;
    let encoded = encode_input_frame(first_fk, &rows).expect("encode input frame");
    let last_fk = first_fk + rows.len() as u64 - 1;
    let decoded = decode_input_frame(first_fk, last_fk, &encoded).expect("decode input frame");
    assert_eq!(decoded.edges_for(first_fk), Some(e0.as_slice()));
    assert_eq!(decoded.edges_for(first_fk + 1), None);
    assert_eq!(decoded.edges_for(first_fk + 2), Some(e2.as_slice()));
    assert_eq!(decoded.edges_for(first_fk + 3), Some(e3.as_slice()));
    assert_eq!(decoded.edges_for(first_fk - 1), None);
    assert_eq!(decoded.edges_for(last_fk + 1), None);

    // Realistic batch: verify strong delta+zstd compression inside a ColdSegment.
    let dir = TempDir::new().expect("tempdir");
    let cold_dir = dir.path().join("input.cold");
    let mut big_rows: Vec<Vec<InputEdge>> = Vec::with_capacity(4_000);
    let mut raw_edges = 0usize;
    for i in 0..4_000u64 {
        let fk = 50_000 + i;
        let row = if i % 200 == 0 {
            vec![InputEdge::coinbase()]
        } else {
            vec![
                InputEdge {
                    parent: Fk(fk - (i % 500 + 1)),
                    vout: (i % 3) as u32,
                },
                InputEdge {
                    parent: Fk(fk - (i % 500 + 1)),
                    vout: (i % 3) as u32 + 1,
                },
            ]
        };
        raw_edges += row.len();
        big_rows.push(row);
    }
    let refs: Vec<Option<&[InputEdge]>> = big_rows.iter().map(|v| Some(v.as_slice())).collect();
    let frame_bytes = encode_input_frame(50_000, &refs).expect("encode big frame");
    let seg = ColdSegment::write_frames(
        &cold_dir,
        1,
        TableKind::Input,
        ColdCodec::InputDeltaV1,
        50_000,
        53_999,
        &[(50_000, frame_bytes)],
        None,
    )
    .expect("write input cold segment");
    let on_disk = std::fs::metadata(&seg.path).expect("meta").len();
    assert!(
        on_disk < (raw_edges * 8) as u64 / 3,
        "expected >3x compression on realistic delta edges: on_disk={on_disk} raw={}",
        raw_edges * 8
    );
    let raw_back = seg.read_frame(0, None).expect("read input frame");
    let dec = decode_input_frame(50_000, 53_999, &raw_back).expect("decode big frame");
    for (i, expected) in big_rows.iter().enumerate() {
        assert_eq!(dec.edges_for(50_000 + i as u64), Some(expected.as_slice()));
    }
}

#[test]
fn cold_seg_compress_before_xor_with_store_secret() {
    let dir = TempDir::new().expect("tempdir");
    let secret = StoreSecret::from_bytes([0x5Au8; 32]);
    let wrong_secret = StoreSecret::from_bytes([0xA5u8; 32]);
    let marker = b"OP_RETURN_AV_SIGNATURE_MARKER___";
    let mut payload = Vec::with_capacity(64 * 1024);
    while payload.len() < 64 * 1024 {
        payload.extend_from_slice(marker);
    }

    let plain_seg = ColdSegment::write_frames(
        &dir.path().join("plain"),
        1,
        TableKind::SeqSigWit,
        ColdCodec::RawBytes,
        1,
        100,
        &[(1, payload.clone())],
        None,
    )
    .expect("plain segment");
    let xor_seg = ColdSegment::write_frames(
        &dir.path().join("xor"),
        1,
        TableKind::SeqSigWit,
        ColdCodec::RawBytes,
        1,
        100,
        &[(1, payload.clone())],
        Some(&secret),
    )
    .expect("xor segment");

    assert_eq!(xor_seg.flags & FLAG_XOR_SECRET, FLAG_XOR_SECRET);
    let plain_len = std::fs::metadata(&plain_seg.path)
        .expect("plain meta")
        .len();
    let xor_len = std::fs::metadata(&xor_seg.path).expect("xor meta").len();
    // Compress-before-XOR produces identical compressed size to plain zstd.
    assert_eq!(plain_len, xor_len);
    assert!(
        xor_len < 4096,
        "expected strong compression before XOR: {xor_len}"
    );

    // On-disk bytes must not start with zstd frame magic (0x28 B5 2F FD) or contain marker.
    let disk_bytes = std::fs::read(&xor_seg.path).expect("read xor file");
    let frame_off = xor_seg.frames[0].comp_off as usize;
    assert_ne!(
        &disk_bytes[frame_off..frame_off + 4],
        &[0x28, 0xB5, 0x2F, 0xFD]
    );
    assert!(
        !disk_bytes.windows(marker.len()).any(|w| w == marker),
        "plaintext marker leaked on disk"
    );

    // Matching secret decodes cleanly.
    let got = xor_seg
        .read_frame(0, Some(&secret))
        .expect("read with secret");
    assert_eq!(got, payload);

    // Opening without secret refuses as Corrupt.
    assert!(matches!(
        ColdSegment::open(xor_seg.path.clone(), 1, TableKind::SeqSigWit, 1, 100, false),
        Err(StoreError::Corrupt(_))
    ));
    // Reading with wrong secret fails zstd checksum / frame decode.
    assert!(matches!(
        xor_seg.read_frame(0, Some(&wrong_secret)),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn cold_seg_detects_corrupt_header_index_payload_and_truncation() {
    let dir = TempDir::new().expect("tempdir");
    let cold_dir = dir.path().join("txstat.cold");
    let payload: Vec<u8> = (0..4096u32).flat_map(|i| i.to_le_bytes()).collect();
    let seg = ColdSegment::write_frames(
        &cold_dir,
        1,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        1,
        2048,
        &[(1, payload)],
        None,
    )
    .expect("write seg");
    let orig = std::fs::read(&seg.path).expect("read orig");

    // 1. Corrupt compressed payload byte -> zstd xxHash32 checksum catches it.
    let p1 = cold_dir.join("bad_payload.zst");
    let mut b1 = orig.clone();
    let mid = seg.frames[0].comp_off as usize + (seg.frames[0].comp_len as usize / 2);
    b1[mid] ^= 0x01;
    std::fs::write(&p1, &b1).expect("write b1");
    let s1 = ColdSegment::open(p1, 1, TableKind::TxStat, 1, 2048, false).expect("open b1");
    assert!(matches!(
        s1.read_frame(0, None),
        Err(StoreError::Corrupt(_))
    ));

    // 2. Corrupt frame index byte -> trailer SHA-256 catches it at open.
    let p2 = cold_dir.join("bad_index.zst");
    let mut b2 = orig.clone();
    let idx_byte = orig.len() - 20;
    b2[idx_byte] ^= 0x80;
    std::fs::write(&p2, &b2).expect("write b2");
    assert!(matches!(
        ColdSegment::open(p2, 1, TableKind::TxStat, 1, 2048, false),
        Err(StoreError::Corrupt(_))
    ));

    // 3. Unknown flag bit in header -> refused at open.
    let p3 = cold_dir.join("bad_flags.zst");
    let mut b3 = orig.clone();
    b3[11] |= 0x40;
    std::fs::write(&p3, &b3).expect("write b3");
    assert!(matches!(
        ColdSegment::open(p3, 1, TableKind::TxStat, 1, 2048, false),
        Err(StoreError::Corrupt(_))
    ));

    // 4. Truncated file -> refused at open.
    let p4 = cold_dir.join("truncated.zst");
    std::fs::write(&p4, &orig[..orig.len() - 5]).expect("write b4");
    assert!(matches!(
        ColdSegment::open(p4, 1, TableKind::TxStat, 1, 2048, false),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn cold_manifest_atomic_publish_and_crash_orphan_sweep() {
    let dir = TempDir::new().expect("tempdir");
    let cold_dir = dir.path().join("txstat.cold");
    let seg1 = ColdSegment::write_frames(
        &cold_dir,
        1,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        1,
        10,
        &[(1, vec![7u8; 80])],
        None,
    )
    .expect("seg1");
    // Missing manifest alongside a committed segment file must refuse.
    assert!(matches!(
        ColdStore::open(
            cold_dir.clone(),
            TableKind::TxStat,
            0,
            None,
            DEFAULT_FRAME_CACHE_CAP,
        ),
        Err(StoreError::Corrupt(_))
    ));

    let manifest = ColdManifest {
        table_kind: TableKind::TxStat,
        tail_gen: 2,
        next_seg_id: 2,
        next_tail_gen: 3,
        tail_first_fk: 11,
        tail_raw_base_off: 0,
        segments: vec![ManifestSegEntry {
            seg_id: 1,
            first_fk: 1,
            last_fk: 10,
        }],
    };
    manifest.write_atomic(&cold_dir).expect("write manifest");

    // Plant crash leftovers: unreferenced seg, old tail, active tail, and .tmp.
    let orphan_seg = cold_dir.join(seg_file_name(99));
    let orphan_tail = cold_dir.join(tail_file_name(1));
    let active_tail = cold_dir.join(tail_file_name(2));
    let orphan_tmp = cold_dir.join("seg.000002.zst.tmp");
    std::fs::write(&orphan_seg, b"junk").expect("orphan seg");
    std::fs::write(&orphan_tail, b"old tail").expect("orphan tail");
    std::fs::write(&active_tail, b"active tail").expect("active tail");
    std::fs::write(&orphan_tmp, b"partial").expect("orphan tmp");

    let store = ColdStore::open(
        cold_dir.clone(),
        TableKind::TxStat,
        0,
        None,
        DEFAULT_FRAME_CACHE_CAP,
    )
    .expect("open cold store");
    assert_eq!(store.cold_end(), 10);
    assert!(seg1.path.exists());
    assert!(active_tail.exists());
    assert!(!orphan_seg.exists());
    assert!(!orphan_tail.exists());
    assert!(!orphan_tmp.exists());

    // Corrupt manifest checksum must refuse on reopen.
    let mp = manifest_path(&cold_dir);
    let mut mbytes = std::fs::read(&mp).expect("read manifest");
    let last = mbytes.len() - 1;
    mbytes[last] ^= 0xFF;
    std::fs::write(&mp, &mbytes).expect("corrupt manifest");
    assert!(matches!(
        ColdStore::open(
            cold_dir,
            TableKind::TxStat,
            0,
            None,
            DEFAULT_FRAME_CACHE_CAP
        ),
        Err(StoreError::Corrupt(_))
    ));
}

#[test]
fn cold_store_frame_cache_bounds_memory_and_serves_hits() {
    let dir = TempDir::new().expect("tempdir");
    let cold_dir = dir.path().join("txstat.cold");
    let frames: Vec<(u64, Vec<u8>)> = (0..10u64)
        .map(|i| (i * 8 + 1, vec![(i as u8) + 1; 64]))
        .collect();
    ColdSegment::write_frames(
        &cold_dir,
        1,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        1,
        80,
        &frames,
        None,
    )
    .expect("write 10-frame seg");
    let manifest = ColdManifest {
        table_kind: TableKind::TxStat,
        tail_gen: 0,
        next_seg_id: 2,
        next_tail_gen: 1,
        tail_first_fk: 1,
        tail_raw_base_off: 0,
        segments: vec![ManifestSegEntry {
            seg_id: 1,
            first_fk: 1,
            last_fk: 80,
        }],
    };
    manifest.write_atomic(&cold_dir).expect("write manifest");

    let store = ColdStore::open(cold_dir, TableKind::TxStat, 0, None, 4).expect("open");
    let seg = store.find_segment(1).expect("seg");
    for (idx, (_, expected_frame)) in frames.iter().enumerate() {
        let got = store.read_frame_cached(seg, idx).expect("read frame");
        assert_eq!(&*got, expected_frame);
        assert!(store.cached_frame_count() <= 4);
    }
    assert_eq!(store.cached_frame_count(), 4);
    let hit = store.read_frame_cached(seg, 9).expect("cache hit");
    assert_eq!(&*hit, &frames[9].1);
}
