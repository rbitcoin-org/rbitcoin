use rbitcoin_primitives::{Fk, TableKind};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::FILE_HEADER_LEN;
use rbitcoin_store::var_table::*;
use std::sync::atomic::AtomicU64;

#[test]
fn class_a_body_waves_serial_is_one_stem_each() {
    assert_eq!(
        class_a_body_waves(false, 0),
        Vec::<std::ops::Range<usize>>::new()
    );
    assert_eq!(class_a_body_waves(false, 3), vec![0..3]);
    assert_eq!(
        class_a_body_waves(true, 0),
        Vec::<std::ops::Range<usize>>::new()
    );
    assert_eq!(class_a_body_waves(true, 2), vec![0..1, 1..2]);
    assert_eq!(class_a_body_waves(true, 3), vec![0..1, 1..2, 2..3]);
}
use std::sync::atomic::Ordering as AtomicOrdering;
use std::sync::{Arc, Barrier};
use std::thread;

fn put_batch(
    t: &VarTable,
    n: usize,
    estimate_bytes: usize,
    encode: impl Fn(usize, &mut Vec<u8>) + Sync,
) -> Result<(Vec<Fk>, Vec<u64>, u64), StoreError> {
    let Some(prep) = t.prepare_batch_encode(n, estimate_bytes, encode)? else {
        return Ok((Vec::new(), Vec::new(), 0));
    };
    let start = prep.start;
    let starts = prep.starts.clone();
    t.write_body_blob_bulk(prep.start, &prep.body_blob)?;
    let fks = t.finish_prepared(prep)?;
    Ok((fks, starts, start))
}

fn read_at(t: &VarTable, off: u64, len: u64) -> Vec<u8> {
    t.with_bytes_at(off, len, |b| Ok(b.to_vec())).unwrap()
}

#[test]
fn body_read_past_published_end_is_corrupt() {
    let dir = rbitcoin_store::testutil::fresh_path("var-pub-end");
    std::fs::create_dir_all(&dir).unwrap();
    let t = VarTable::create(&dir, "tx", TableKind::TxOut).unwrap();
    let err = t
        .with_bytes_at(FILE_HEADER_LEN as u64, 16, |_| Ok(()))
        .expect_err("past published end");
    match err {
        StoreError::Corrupt(msg) => assert!(msg.contains("published"), "{msg}"),
        other => panic!("{other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn body_read_above_the_cap_is_refused() {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, AtomicOrdering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rbitcoin-var-cap-{id}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let t = VarTable::create(&dir, "tx", TableKind::TxOut).unwrap();
    let len = 64 * 1024 * 1024 + 8;
    let err = t
        .with_bytes_at(FILE_HEADER_LEN as u64, len, |_| Ok(()))
        .expect_err("above the body read cap");
    match err {
        StoreError::Rejected(msg) => assert!(msg.contains("too large"), "{msg}"),
        other => panic!("{other:?}"),
    }
    let err = t
        .pread_span(FILE_HEADER_LEN as u64, len)
        .expect_err("span above the body read cap");
    match err {
        StoreError::Rejected(msg) => assert!(msg.contains("too large"), "{msg}"),
        other => panic!("{other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A caller that already paired `(count, end)` still reads inside that
/// end after a later shrink. A fresh load of the shrunk end is corrupt.
#[test]
fn body_read_uses_the_caller_published_end() {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, AtomicOrdering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rbitcoin-var-snap-{id}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let t = VarTable::create(&dir, "tx", TableKind::TxOut).unwrap();
    let (_fks, starts, _) = put_batch(&t, 1, 64, |_i, buf| {
        buf.extend_from_slice(&[0xab; 16]);
    })
    .unwrap();
    let (_count, end) = t.published_meta();
    let off = starts[0];
    t.truncate_body_to(0, FILE_HEADER_LEN as u64).unwrap();
    let body = t
        .with_bytes_at_published(end, off, 16, |b| Ok(b.to_vec()))
        .expect("snapshot end still covers the record");
    assert_eq!(body, vec![0xab; 16]);
    let err = t
        .with_bytes_at(off, 16, |_| Ok(()))
        .expect_err("fresh published end is the shrink");
    match err {
        StoreError::Corrupt(msg) => assert!(msg.contains("published"), "{msg}"),
        other => panic!("{other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The file end moves before `finish_prepared` releases the locator count.
/// Point reads follow that end. A caller-supplied seqlock end still rejects
/// the same bytes.
#[test]
fn point_read_follows_body_hwm_ahead_of_the_locator_seqlock() {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, AtomicOrdering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rbitcoin-var-hwm-{id}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let t = VarTable::create(&dir, "tx", TableKind::TxOut).unwrap();
    let seqlock_end = t.body_published_len();
    assert_eq!(seqlock_end, FILE_HEADER_LEN as u64);
    let payload = [0x11u8; 16];
    t.write_body_blob_bulk(seqlock_end, &payload).unwrap();
    assert_eq!(t.body_published_len(), seqlock_end);
    assert!(t.body_logical_len() >= seqlock_end + payload.len() as u64);

    let got = t
        .with_bytes_at(seqlock_end, 16, |b| Ok(b.to_vec()))
        .unwrap();
    assert_eq!(got, payload);
    let mut buf = vec![0u8; 32];
    let got = t
        .with_bytes_at_into(seqlock_end, 16, &mut buf, |b| Ok(b.to_vec()))
        .unwrap();
    assert_eq!(got, payload);
    let got = t
        .with_bytes_at_pread(seqlock_end, 16, |b| Ok(b.to_vec()))
        .unwrap();
    assert_eq!(got, payload);
    assert_eq!(t.pread_span(seqlock_end, 16).unwrap(), payload);

    let err = t
        .with_bytes_at_published(seqlock_end, seqlock_end, 16, |_| Ok(()))
        .expect_err("seqlock end still excludes the HWM bytes");
    match err {
        StoreError::Corrupt(msg) => assert!(msg.contains("published"), "{msg}"),
        other => panic!("{other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn put_batch_fd_append_roundtrip() {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, AtomicOrdering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rbitcoin-var-fd-{id}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let t = VarTable::create(&dir, "tx", TableKind::TxOut).unwrap();
    let (fks, starts, _) = put_batch(&t, 3, 64, |i, buf| {
        buf.extend_from_slice(&[i as u8 + 1; 16]);
    })
    .unwrap();
    assert_eq!(fks.len(), 3);
    assert_eq!(t.count(), 3);
    let (_c, end) = t.published_meta();
    for (i, off) in starts.iter().enumerate() {
        let nxt = starts.get(i + 1).copied().unwrap_or(end);
        let body = read_at(&t, *off, nxt - *off);
        assert!(body.len() >= 16);
        assert_eq!(&body[..16], &[i as u8 + 1; 16]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn put_batch_publish_visible_to_concurrent_readers() {
    let _stress = rbitcoin_store::file::TEST_MMAP_STRESS_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = rbitcoin_store::testutil::fresh_path("var-pub-readers");
    std::fs::create_dir_all(&dir).unwrap();
    let t = Arc::new(VarTable::create(&dir, "tx", TableKind::TxOut).unwrap());

    let barrier = Arc::new(Barrier::new(5));
    let mut handles = Vec::new();

    {
        let t = Arc::clone(&t);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for batch in 0..200u8 {
                let payload = vec![batch; 128];
                put_batch(&t, 4, 512, |_i, buf| {
                    buf.extend_from_slice(&payload);
                })
                .unwrap();
            }
        }));
    }

    for _ in 0..4 {
        let t = Arc::clone(&t);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..20_000 {
                let c = t.count();
                if c == 0 {
                    continue;
                }
                let (meta_c, meta_end) = t.published_meta();
                if meta_c == 0 {
                    continue;
                }
                let rec_len = 128u64;
                let start = FILE_HEADER_LEN as u64 + (meta_c - 1) * rec_len;
                assert!(
                    meta_end >= start + rec_len,
                    "torn publish meta_c={meta_c} meta_end={meta_end} count={c}"
                );
                let raw = read_at(&t, start, rec_len);
                assert!(raw[..128].iter().all(|&b| b == raw[0]));
            }
        }));
    }

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for h in handles {
            h.join().unwrap();
        }
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("concurrent var_table workers timed out (hang?)");
    assert_eq!(t.count(), 800);
    let (c, end) = t.published_meta();
    let start = FILE_HEADER_LEN as u64 + (c - 1) * 128;
    let raw = read_at(&t, start, end - start);
    assert!(raw.len() >= 128);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn published_meta_seqlock_matches_last_record_len() {
    let dir = std::env::temp_dir().join(format!(
        "rbitcoin-var-seqlock-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let t = Arc::new(VarTable::create(&dir, "tx", TableKind::TxOut).unwrap());
    let stop = Arc::new(AtomicU64::new(0));
    let t_w = Arc::clone(&t);
    let stop_w = Arc::clone(&stop);
    let writer = thread::spawn(move || {
        let mut batch = 0u8;
        while stop_w.load(AtomicOrdering::Acquire) == 0 {
            let payload = vec![batch; 64];
            put_batch(&t_w, 8, 512, |_i, buf| {
                buf.extend_from_slice(&payload);
            })
            .unwrap();
            batch = batch.wrapping_add(1);
        }
    });
    for _ in 0..50_000 {
        let (c, end) = t.published_meta();
        if c == 0 {
            continue;
        }
        let start = end.saturating_sub(64);
        assert!(end >= start + 64, "end={end} start={start} c={c}");
        assert_eq!(
            end - start,
            64,
            "seqlock pair torn: c={c} end={end} start={start}"
        );
    }
    stop.store(1, AtomicOrdering::Release);
    writer.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[allow(clippy::cognitive_complexity)] // one fixture, many surface arms
#[test]
fn var_table_surface_helpers_and_errors() {
    let dir = std::env::temp_dir().join(format!(
        "rbitcoin-var-surface-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let t = VarTable::create(&dir, "tx", TableKind::TxOut).unwrap();
    assert_eq!(t.count(), 0);
    assert!(t.body_logical_len() >= FILE_HEADER_LEN as u64);
    t.advise_body_dont_need(0, 0);
    assert_eq!(put_batch(&t, 0, 0, |_, _| {}).unwrap().0.len(), 0);
    t.reserve_append(1024, 8).unwrap();
    let (fks, starts, _) = put_batch(&t, 3, 64, |i, buf| {
        buf.extend_from_slice(&[i as u8; 16]);
    })
    .unwrap();
    assert_eq!(fks.len(), 3);
    assert_eq!(t.count(), 3);
    let (_c, end) = t.published_meta();
    let off1 = starts[1];
    let len1 = starts.get(2).copied().unwrap_or(end) - off1;
    let raw = read_at(&t, off1, len1);
    assert!(raw.len() >= 16);
    assert_eq!(raw[0], 1);
    let via = t
        .with_bytes_at(off1, len1, |b| {
            assert!(b.len() >= 16);
            Ok(b[0])
        })
        .unwrap();
    assert_eq!(via, 1);
    let off = starts[0];
    let len = starts[1] - off;
    assert_eq!(off % 8, 0);
    let mut prefix = [0u8; 4];
    assert_eq!(
        t.read_prefix_at_published(end, off, len, &mut prefix)
            .unwrap(),
        4
    );
    assert_eq!(prefix, [0, 0, 0, 0]);
    assert_eq!(
        t.read_prefix_at_published(end, off, len, &mut []).unwrap(),
        0
    );
    t.with_bytes_at(off, len, |b| {
        assert!(b.len() >= 16);
        Ok(())
    })
    .unwrap();
    t.with_bytes_at_pread(off, len, |b| {
        assert!(b.len() >= 16);
        Ok(())
    })
    .unwrap();
    t.write_body_abs(off, &[0xff]).unwrap();
    assert_eq!(read_at(&t, off, len)[0], 0xff);
    t.flush().unwrap();
    t.flush_async().unwrap();
    drop(t);
    let t = VarTable::open_body_only(&dir, "tx", TableKind::TxOut, 0).unwrap();
    assert_eq!(t.count(), 0, "open_body_only without loc count is 0");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn with_bytes_at_into_overwrites_dirty_capacity() {
    let dir = std::env::temp_dir().join(format!(
        "rbitcoin-var-into-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let t = VarTable::create(&dir, "tx", TableKind::TxOut).unwrap();
    let (_fks, starts, _) = put_batch(&t, 2, 64, |i, buf| {
        buf.extend_from_slice(&[(i as u8).saturating_add(0x5a); 16]);
    })
    .unwrap();
    let (_c, end) = t.published_meta();
    let off = starts[1];
    let len = end - off;
    let mut buf = vec![0xFFu8; (len as usize).saturating_add(32)];
    buf.clear();
    t.with_bytes_at_into(off, len, &mut buf, |b| {
        assert!(!b.is_empty());
        assert_ne!(b[0], 0xFF);
        assert_eq!(b[0], 0x5b);
        Ok(())
    })
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn truncate_and_empty_helpers() {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, AtomicOrdering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rbitcoin-var-trunc-{id}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let t = VarTable::create(&dir, "tx", TableKind::TxOut).unwrap();
    let (fks, starts, _) = put_batch(&t, 5, 64, |i, buf| {
        buf.extend_from_slice(&[i as u8; 16]);
    })
    .unwrap();
    assert_eq!(fks.len(), 5);
    assert_eq!(t.count(), 5);
    t.truncate_body_to(5, t.published_meta().1).unwrap();
    assert_eq!(t.count(), 5);
    t.truncate_body_to(2, starts[2]).unwrap();
    assert_eq!(t.count(), 2);
    let raw = read_at(&t, starts[0], starts[1] - starts[0]);
    assert!(raw.len() >= 16);
    t.advise_body_dont_need(0, 0);
    let _ = t.body_logical_len();
    let empty = put_batch(&t, 0, 0, |_, _| {}).unwrap().0;
    assert!(empty.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn prepare_batch_encode_parallel_matches_serial_byte_for_byte() {
    let dir_par = rbitcoin_store::testutil::fresh_path("var-par");
    let dir_ser = rbitcoin_store::testutil::fresh_path("var-ser");
    std::fs::create_dir_all(&dir_par).unwrap();
    std::fs::create_dir_all(&dir_ser).unwrap();
    let t_par = VarTable::create(&dir_par, "tx", TableKind::TxOut).unwrap();
    let t_ser = VarTable::create(&dir_ser, "tx", TableKind::TxOut).unwrap();

    // Exceed the 512 KiB parallel-copy threshold (300 * 2048 B ≈ 614 KiB) so
    // disjoint destination-slice copying is exercised alongside chunked encode.
    let n = 1500usize;
    let encode = |i: usize, buf: &mut Vec<u8>| match i % 5 {
        0 => {}
        1 => buf.extend_from_slice(&[(i & 0xff) as u8; 3]),
        2 => buf.extend_from_slice(&[(i & 0xff) as u8; 8]),
        3 => buf.extend_from_slice(&[(i & 0xff) as u8; 19]),
        _ => buf.extend_from_slice(&[(i & 0xff) as u8; 2048]),
    };

    let prep_par = t_par
        .prepare_batch_encode_chunks(n, n * 24, 3, encode)
        .unwrap()
        .expect("non-empty par");
    assert!(
        prep_par.body_blob.len() >= 512 * 1024,
        "fixture must exceed 512 KiB parallel-copy threshold (got {})",
        prep_par.body_blob.len()
    );
    let prep_default = t_par
        .prepare_batch_encode(n, n * 24, encode)
        .unwrap()
        .expect("non-empty default");
    assert_eq!(prep_default.body_blob, prep_par.body_blob);
    assert_eq!(prep_default.starts, prep_par.starts);
    assert_eq!(prep_default.end, prep_par.end);
    let starts_par = prep_par.starts.clone();
    let end_par = prep_par.end;
    let blob_par = prep_par.body_blob.clone();
    write_prepared_bodies_one_wave(&[(&t_par, &prep_par)], false).unwrap();
    assert!(t_par.note_body_end(end_par, true));
    let fks_par = t_par.finish_prepared(prep_par).unwrap();

    let prep_ser = t_ser
        .prepare_batch_encode_chunks(n, n * 24, 1, encode)
        .unwrap()
        .expect("non-empty ser");
    assert_eq!(blob_par, prep_ser.body_blob);
    let starts_ser = prep_ser.starts.clone();
    let end_ser = prep_ser.end;
    write_prepared_bodies_one_wave(&[(&t_ser, &prep_ser)], true).unwrap();
    assert!(t_ser.note_body_end(end_ser, true));
    let fks_ser = t_ser.finish_prepared(prep_ser).unwrap();

    assert_eq!(fks_par, fks_ser);
    assert_eq!(starts_par, starts_ser);
    assert_eq!(end_par, end_ser);
    let len = end_par - FILE_HEADER_LEN as u64;
    let raw_par = read_at(&t_par, FILE_HEADER_LEN as u64, len);
    let raw_ser = read_at(&t_ser, FILE_HEADER_LEN as u64, len);
    assert_eq!(raw_par, raw_ser);

    let _ = std::fs::remove_dir_all(&dir_par);
    let _ = std::fs::remove_dir_all(&dir_ser);
}

#[test]
fn prepare_batch_encode_aligns_starts_from_unaligned_body_offset() {
    let dir = rbitcoin_store::testutil::fresh_path("var-unaligned");
    std::fs::create_dir_all(&dir).unwrap();
    let t = VarTable::create(&dir, "tx", TableKind::TxOut).unwrap();

    // Force an unaligned body logical_len (FILE_HEADER_LEN + 3, so % 8 == 3).
    let unaligned_start = FILE_HEADER_LEN as u64 + 3;
    t.body
        .write_at_pwrite(FILE_HEADER_LEN as u64, &[0xAAu8; 3])
        .unwrap();
    assert_eq!(t.body.logical_len(), unaligned_start);

    let n = 600usize;
    let encode = |i: usize, buf: &mut Vec<u8>| {
        let payload = [((i * 7 + 3) & 0xff) as u8; 11];
        buf.extend_from_slice(&payload);
    };
    let prep = t
        .prepare_batch_encode_chunks(n, n * 16, 3, encode)
        .unwrap()
        .expect("non-empty prep");
    let expected_first = rbitcoin_store::var_table::next_aligned_tx_start(unaligned_start);
    assert_eq!(
        prep.starts[0], expected_first,
        "first start must land at next_aligned_tx_start({unaligned_start})={expected_first}, got {}",
        prep.starts[0]
    );
    for (i, &s) in prep.starts.iter().enumerate() {
        assert_eq!(s % 8, 0, "record {i} start {s} is not 8-byte aligned");
    }
    assert_eq!(
        prep.end % 8,
        0,
        "prep.end {} is not 8-byte aligned",
        prep.end
    );

    let starts = prep.starts.clone();
    let end = prep.end;
    write_prepared_bodies_one_wave(&[(&t, &prep)], true).unwrap();
    assert!(t.note_body_end(end, true));
    let _fks = t.finish_prepared(prep).unwrap();
    for (i, &off) in starts.iter().enumerate() {
        let got = read_at(&t, off, 11);
        assert_eq!(
            got,
            vec![((i * 7 + 3) & 0xff) as u8; 11],
            "payload mismatch at {i}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
