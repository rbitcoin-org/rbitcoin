use rbitcoin_primitives::{Fk, TableKind, SCHEMA_VERSION};
use rbitcoin_store::cold_seg::{
    cold_dir_has_payload, decode_input_frame, encode_input_frame, ensure_manifest_initialized,
    manifest_path, seg_file_name, tail_file_name, ColdCodec, ColdManifest, ColdSeg, ColdSegment,
    ColdStore, ManifestSegEntry, PendingSeal, RAW_GEN0_SENTINEL,
};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::index_build_uring::{run_on_session, ReadJob};
use rbitcoin_store::input::{InputEdge, FK_LIMIT, VOUT_LIMIT};
use rbitcoin_store::io_handle::IoHandle;
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::uring_session::UringSession;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn tmp_dir(tag: &str) -> TempDir {
    TempDir::labeled(&format!("cold-seg-{tag}")).unwrap()
}

#[test]
fn raw_segment_roundtrip_and_frame_cache_bounds() {
    let dir = tmp_dir("raw-rt");
    let cold_dir = dir.join("txstat.cold");
    std::fs::create_dir_all(&cold_dir).unwrap();

    let mut manifest = ColdManifest::empty(TableKind::TxStat, 32);
    manifest.tail_gen = 1;
    manifest.next_tail_gen = 2;
    let mut fk = 1u64;
    for seg_id in 1..=5u32 {
        let seg_first = fk;
        let mut frames = Vec::new();
        for _ in 0..4 {
            let mut raw = Vec::with_capacity(64);
            for _ in 0..8 {
                raw.extend_from_slice(&fk.to_le_bytes());
                fk += 1;
            }
            frames.push((fk - 8, raw));
        }
        let seg_last = fk - 1;
        ColdSegment::write_frames(
            &cold_dir,
            seg_id,
            TableKind::TxStat,
            ColdCodec::RawBytes,
            seg_first,
            seg_last,
            &frames,
        )
        .unwrap();
        manifest.segments.push(ManifestSegEntry {
            seg_id,
            raw_tail_gen: 0,
            first_fk: seg_first,
            last_fk: seg_last,
        });
    }
    manifest.next_seg_id = 6;
    manifest.tail_first_fk = fk;
    manifest.tail_raw_base_off = 32 + (fk - 1) * 8;
    manifest.write_atomic(&cold_dir).unwrap();

    let store = ColdStore::open_unreclaimed(
        cold_dir.clone(),
        &dir.join("txstat.body"),
        TableKind::TxStat,
        ColdCodec::RawBytes,
        32,
        4,
        2,
        |first| Ok(32 + (first - 1) * 8),
    )
    .unwrap();
    assert_eq!(store.cold_end(), fk - 1);

    for probe_fk in 1..fk {
        let Some(ColdSeg::Sealed(seg)) = store.find_segment(probe_fk) else {
            panic!("missing sealed segment for fk={probe_fk}");
        };
        let (fi, f_first, _) = seg.find_frame(probe_fk).unwrap();
        let buf = store.read_frame_cached(seg, fi).unwrap();
        let off = ((probe_fk - f_first) * 8) as usize;
        assert_eq!(&buf[off..off + 8], &probe_fk.to_le_bytes());
        assert!(store.cached_frame_count() <= 4);
        assert!(store.open_fd_count() <= 2);
    }
    assert!(store.find_segment(0).is_none());
    assert!(store.find_segment(fk).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn input_delta_v1_roundtrip_all_edge_shapes_and_bounds() {
    let first_fk = 10_000u64;
    let r0: Vec<InputEdge> = vec![InputEdge::coinbase()];
    let r1: Vec<InputEdge> = vec![
        InputEdge {
            parent: Fk(9_999),
            vout: 0,
        },
        InputEdge {
            parent: Fk(9_999),
            vout: 3,
        },
        InputEdge {
            parent: Fk(12_345),
            vout: VOUT_LIMIT - 1,
        },
        InputEdge {
            parent: Fk(1),
            vout: 17,
        },
    ];
    let r2: Vec<InputEdge> = vec![InputEdge {
        parent: Fk(FK_LIMIT - 1),
        vout: 1,
    }];
    let rows: Vec<Option<&[InputEdge]>> = vec![Some(&r0), None, Some(&r1), Some(&r2)];
    let enc = encode_input_frame(first_fk, &rows).unwrap();
    let dec = decode_input_frame(first_fk, first_fk + 3, &enc).unwrap();
    assert_eq!(dec.edges_for(first_fk), Some(r0.as_slice()));
    assert_eq!(dec.edges_for(first_fk + 1), None);
    assert_eq!(dec.edges_for(first_fk + 2), Some(r1.as_slice()));
    assert_eq!(dec.edges_for(first_fk + 3), Some(r2.as_slice()));
    assert_eq!(dec.edges_for(first_fk - 1), None);
    assert_eq!(dec.edges_for(first_fk + 4), None);

    // Encode bounds guards.
    assert!(encode_input_frame(0, &[None]).is_err());
    let bad_fk = [InputEdge {
        parent: Fk(FK_LIMIT),
        vout: 0,
    }];
    assert!(encode_input_frame(1, &[Some(&bad_fk)]).is_err());
    let bad_vout = [InputEdge {
        parent: Fk(1),
        vout: VOUT_LIMIT,
    }];
    assert!(encode_input_frame(1, &[Some(&bad_vout)]).is_err());
    let bad_cb = [InputEdge {
        parent: Fk::NULL,
        vout: 1,
    }];
    assert!(encode_input_frame(1, &[Some(&bad_cb)]).is_err());

    // Decode guards: huge OOM range, trailing byte, truncated stream.
    assert!(decode_input_frame(1, 1_000_000_000, &enc).is_err());
    let mut with_trail = enc.clone();
    with_trail.push(0);
    assert!(decode_input_frame(first_fk, first_fk + 3, &with_trail).is_err());
    assert!(decode_input_frame(first_fk, first_fk + 3, &enc[..enc.len() - 1]).is_err());
}

#[test]
fn segment_and_manifest_corruption_table() {
    let dir = tmp_dir("corrupt");
    let cold_dir = dir.join("txstat.cold");
    std::fs::create_dir_all(&cold_dir).unwrap();

    let raw = vec![0x42u8; 64];
    let seg = ColdSegment::write_frames(
        &cold_dir,
        1,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        1,
        8,
        &[(1, raw)],
    )
    .unwrap();
    let orig = std::fs::read(&seg.path).unwrap();

    // Invalid write_frames prechecks.
    assert!(ColdSegment::write_frames(
        &cold_dir,
        0,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        1,
        8,
        &[(1, vec![1u8; 8])],
    )
    .is_err());
    assert!(ColdSegment::write_frames(
        &cold_dir,
        2,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        1,
        8,
        &[(2, vec![1u8; 8])],
    )
    .is_err());

    // Bad header / future schema / kind / codec / flags / trailer flip.
    let mut future = orig.clone();
    future[6..8].copy_from_slice(&(SCHEMA_VERSION + 1).to_le_bytes());
    std::fs::write(&seg.path, &future).unwrap();
    assert!(matches!(
        ColdSegment::open(
            seg.path.clone(),
            1,
            TableKind::TxStat,
            ColdCodec::RawBytes,
            1,
            8
        ),
        Err(StoreError::BadSchema(v)) if v == SCHEMA_VERSION + 1
    ));

    type Mutator = fn(&mut Vec<u8>);
    let mutations: &[(&str, Mutator)] = &[
        ("bad_magic", |b| b[0] ^= 0xff),
        ("bad_format", |b| b[4] = 9),
        ("bad_flags", |b| b[11] = 1),
        ("bad_trailer_digest", |b| {
            let n = b.len();
            b[n - 8] ^= 0x01;
        }),
        ("truncated", |b| b.truncate(20)),
    ];
    for (label, mutate) in mutations {
        let mut buf = orig.clone();
        mutate(&mut buf);
        std::fs::write(&seg.path, &buf).unwrap();
        assert!(
            ColdSegment::open(
                seg.path.clone(),
                1,
                TableKind::TxStat,
                ColdCodec::RawBytes,
                1,
                8
            )
            .is_err(),
            "expected corruption refusal for {label}"
        );
    }

    // Verify zstd frame Content_Checksum_flag (bit 2 of FHD byte at offset +4)
    // is set, then flip a byte in the trailing 4-byte xxHash32 checksum.
    let f0 = &seg.frames[0];
    let comp_start = f0.comp_off as usize;
    let comp_end = comp_start + f0.comp_len as usize;
    assert_eq!(
        &orig[comp_start..comp_start + 4],
        &[0x28, 0xb5, 0x2f, 0xfd],
        "expected zstd frame magic"
    );
    assert_ne!(
        orig[comp_start + 4] & 0x04,
        0,
        "zstd Content_Checksum_flag must be enabled"
    );
    let mut flip_frame = orig.clone();
    flip_frame[comp_end - 1] ^= 0x55;
    std::fs::write(&seg.path, &flip_frame).unwrap();
    let opened = ColdSegment::open(
        seg.path.clone(),
        1,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        1,
        8,
    )
    .unwrap();
    let f = std::fs::File::open(&seg.path).unwrap();
    assert!(opened.read_frame_with_file(&f, 0).is_err());

    // Manifest corruption & validation checks.
    let m = ColdManifest {
        table_kind: TableKind::TxStat,
        tail_gen: 1,
        next_seg_id: 2,
        next_tail_gen: 2,
        tail_first_fk: 9,
        tail_raw_base_off: 96,
        segments: vec![ManifestSegEntry {
            seg_id: 1,
            raw_tail_gen: 0,
            first_fk: 1,
            last_fk: 8,
        }],
    };
    let enc = m.encode().unwrap();
    assert_eq!(ColdManifest::decode(&enc, TableKind::TxStat).unwrap(), m);
    assert!(ColdManifest::decode(&enc, TableKind::Input).is_err());
    let mut bad_crc = enc.clone();
    *bad_crc.last_mut().unwrap() ^= 1;
    assert!(ColdManifest::decode(&bad_crc, TableKind::TxStat).is_err());
    let mut future_m = enc.clone();
    future_m[6..8].copy_from_slice(&(SCHEMA_VERSION + 1).to_le_bytes());
    assert!(matches!(
        ColdManifest::decode(&future_m, TableKind::TxStat),
        Err(StoreError::BadSchema(v)) if v == SCHEMA_VERSION + 1
    ));

    let mut dup_id = m.clone();
    dup_id.next_seg_id = 3;
    dup_id.tail_first_fk = 17;
    dup_id.segments.push(ManifestSegEntry {
        seg_id: 1,
        raw_tail_gen: 0,
        first_fk: 9,
        last_fk: 16,
    });
    assert!(dup_id.validate().is_err());

    let mut dup_raw = m.clone();
    dup_raw.next_seg_id = 3;
    dup_raw.tail_gen = 3;
    dup_raw.next_tail_gen = 4;
    dup_raw.tail_first_fk = 17;
    dup_raw.segments[0].raw_tail_gen = 1;
    dup_raw.segments.push(ManifestSegEntry {
        seg_id: 2,
        raw_tail_gen: 1,
        first_fk: 9,
        last_fk: 16,
    });
    assert!(dup_raw.validate().is_err());

    let mut bad_gen0 = m;
    bad_gen0.tail_gen = 0;
    assert!(bad_gen0.validate().is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn manifest_atomic_publish_and_orphan_sweep() {
    let dir = tmp_dir("sweep");
    let cold_dir = dir.join("txstat.cold");

    // Uninitialized directory with non-.tmp file refuses.
    std::fs::create_dir_all(&cold_dir).unwrap();
    std::fs::write(cold_dir.join(seg_file_name(1)), b"stray").unwrap();
    assert!(ColdStore::open_unreclaimed(
        cold_dir.clone(),
        &dir.join("txstat.body"),
        TableKind::TxStat,
        ColdCodec::RawBytes,
        32,
        4,
        4,
        |fk| Ok(32 + (fk - 1) * 8),
    )
    .is_err());
    std::fs::remove_file(cold_dir.join(seg_file_name(1))).unwrap();

    // Uninitialized directory with only .tmp is cleaned cleanly.
    std::fs::write(cold_dir.join("manifest.tmp"), b"partial").unwrap();
    let empty = ColdStore::open_unreclaimed(
        cold_dir.clone(),
        &dir.join("txstat.body"),
        TableKind::TxStat,
        ColdCodec::RawBytes,
        32,
        4,
        4,
        |fk| Ok(32 + (fk - 1) * 8),
    )
    .unwrap();
    assert!(!cold_dir.join("manifest.tmp").exists());
    ensure_manifest_initialized(&cold_dir, &empty.manifest).unwrap();
    assert!(manifest_path(&cold_dir).is_file());

    // Published manifest keeps live sealed + live raw + active tail, sweeps orphans.
    ColdSegment::write_frames(
        &cold_dir,
        1,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        1,
        4,
        &[(1, vec![1u8; 32])],
    )
    .unwrap();
    let live_raw_tail = cold_dir.join(tail_file_name(1));
    let tf = rbitcoin_store::file::TableFile::create(&live_raw_tail, TableKind::TxStat).unwrap();
    tf.write_at_pwrite(16, &[0u8; 16 + 32]).unwrap();
    drop(tf);
    let active_tail = cold_dir.join(tail_file_name(2));
    let tf2 = rbitcoin_store::file::TableFile::create(&active_tail, TableKind::TxStat).unwrap();
    tf2.write_at_pwrite(16, &[0u8; 16]).unwrap();
    drop(tf2);

    let m = ColdManifest {
        table_kind: TableKind::TxStat,
        tail_gen: 2,
        next_seg_id: 3,
        next_tail_gen: 3,
        tail_first_fk: 9,
        tail_raw_base_off: 96,
        segments: vec![
            ManifestSegEntry {
                seg_id: 1,
                raw_tail_gen: 0,
                first_fk: 1,
                last_fk: 4,
            },
            ManifestSegEntry {
                seg_id: 2,
                raw_tail_gen: 1,
                first_fk: 5,
                last_fk: 8,
            },
        ],
    };
    m.write_atomic(&cold_dir).unwrap();
    std::fs::write(cold_dir.join(seg_file_name(99)), b"orphan").unwrap();
    std::fs::write(cold_dir.join(tail_file_name(99)), b"orphan").unwrap();
    std::fs::write(cold_dir.join("seg.000002.zst.tmp"), b"orphan").unwrap();

    let opened = ColdStore::open_unreclaimed(
        cold_dir.clone(),
        &dir.join("txstat.body"),
        TableKind::TxStat,
        ColdCodec::RawBytes,
        32,
        4,
        4,
        |fk| Ok(32 + (fk - 1) * 8),
    )
    .unwrap();
    assert_eq!(opened.segments.len(), 2);
    assert!(opened.segments[0].is_sealed());
    assert!(!opened.segments[1].is_sealed());
    opened.sync_and_sweep_orphans().unwrap();
    assert!(cold_dir.join(seg_file_name(1)).exists());
    assert!(live_raw_tail.exists());
    assert!(active_tail.exists());
    assert!(!cold_dir.join(seg_file_name(99)).exists());
    assert!(!cold_dir.join(tail_file_name(99)).exists());
    assert!(!cold_dir.join("seg.000002.zst.tmp").exists());
    assert_eq!(RAW_GEN0_SENTINEL, u32::MAX);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cold_dir_has_payload_fail_closed() {
    let dir = tmp_dir("payload");
    let cold_dir = dir.join("input.cold");
    assert!(!cold_dir_has_payload(&cold_dir, TableKind::Input));

    std::fs::create_dir_all(&cold_dir).unwrap();
    assert!(!cold_dir_has_payload(&cold_dir, TableKind::Input));

    std::fs::write(cold_dir.join("manifest.tmp"), b"tmp").unwrap();
    assert!(!cold_dir_has_payload(&cold_dir, TableKind::Input));

    ColdManifest::empty(TableKind::Input, 16)
        .write_atomic(&cold_dir)
        .unwrap();
    assert!(!cold_dir_has_payload(&cold_dir, TableKind::Input));

    // Corrupt manifest fails closed -> true.
    std::fs::write(manifest_path(&cold_dir), b"corrupt").unwrap();
    assert!(cold_dir_has_payload(&cold_dir, TableKind::Input));

    // Dangling symlink fails closed -> true.
    #[cfg(unix)]
    {
        let sym = dir.join("dangling.cold");
        std::os::unix::fs::symlink(dir.join("missing-target"), &sym).unwrap();
        assert!(cold_dir_has_payload(&sym, TableKind::Input));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_seg_file_for_session_two_sessions_smoke() {
    let dir = tmp_dir("session-smoke");
    let cold_dir = dir.join("input.cold");
    std::fs::create_dir_all(&cold_dir).unwrap();

    let e1 = [InputEdge::coinbase()];
    let e2 = [InputEdge {
        parent: Fk(1),
        vout: 0,
    }];
    let frame = encode_input_frame(1, &[Some(&e1), Some(&e2)]).unwrap();
    ColdSegment::write_frames(
        &cold_dir,
        1,
        TableKind::Input,
        ColdCodec::InputDeltaV1,
        1,
        2,
        &[(1, frame)],
    )
    .unwrap();
    ColdManifest {
        table_kind: TableKind::Input,
        tail_gen: 1,
        next_seg_id: 2,
        next_tail_gen: 2,
        tail_first_fk: 3,
        tail_raw_base_off: 32,
        segments: vec![ManifestSegEntry {
            seg_id: 1,
            raw_tail_gen: 0,
            first_fk: 1,
            last_fk: 2,
        }],
    }
    .write_atomic(&cold_dir)
    .unwrap();

    let store = ColdStore::open_unreclaimed(
        cold_dir,
        &dir.join("input.body"),
        TableKind::Input,
        ColdCodec::InputDeltaV1,
        16,
        4,
        4,
        |_| Ok(16),
    )
    .unwrap();
    let Some(ColdSeg::Sealed(seg)) = store.find_segment(1) else {
        panic!("expected sealed segment");
    };
    let fe = seg.frames[0];

    for _ in 0..2 {
        let f = store.open_seg_file_for_session(seg).unwrap();
        let mut jobs = vec![ReadJob::new(
            (IoHandle::from_file(&f), seg.path.as_path()),
            fe.comp_off,
            u64::from(fe.comp_len),
        )
        .unwrap()];
        match UringSession::new(32) {
            Ok(mut session) => run_on_session(&mut session, &mut jobs).unwrap(),
            Err(StoreError::Unavailable) => {
                rbitcoin_store::index_build_uring::libc_complete(&mut jobs[0], 0).unwrap();
            }
            Err(e) => panic!("unexpected session error: {e}"),
        }
        let raw = seg.decode_compressed_frame(0, &jobs[0].buf).unwrap();
        let dec = decode_input_frame(1, 2, &raw).unwrap();
        assert_eq!(dec.edges_for(1), Some(e1.as_slice()));
        assert_eq!(dec.edges_for(2), Some(e2.as_slice()));
    }
}

#[test]
fn pending_seal_sets_ready_on_worker_panic() {
    let ready = Arc::new(AtomicBool::new(false));
    let mut seal = PendingSeal::<()>::spawn("test-panic-seal", Arc::clone(&ready), || {
        panic!("simulated seal worker panic");
    })
    .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !ready.load(Ordering::Acquire) {
        assert!(
            std::time::Instant::now() < deadline,
            "ReadyGuard must set ready even when worker panics"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let err = seal.join().expect_err("panicked worker must fail join");
    assert!(
        err.to_string().contains("cold seal worker panicked"),
        "unexpected join error: {err}"
    );
}
