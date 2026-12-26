use rbitcoin_primitives::{Fk, Height};
use rbitcoin_store::block_filter::*;
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::FILE_HEADER_LEN;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

fn tmp_dir() -> rbitcoin_store::testutil::TempDir {
    rbitcoin_store::testutil::TempDir::labeled("blockfilter").unwrap()
}

fn slot(h: u32) -> BlockFilterSlot {
    BlockFilterSlot {
        header_fk: Fk(u64::from(h) + 100),
        filter_hash: [h as u8; 32],
        filter_header: [h as u8 ^ 0xff; 32],
    }
}

fn put_range(t: &BlockFilterTable, from: u32, to: u32) {
    let bodies: Vec<Vec<u8>> = (from..=to).map(|h| vec![h as u8; 3 + h as usize]).collect();
    let recs: Vec<BlockFilterRecord<'_>> = (from..=to)
        .zip(&bodies)
        .map(|(h, b)| BlockFilterRecord {
            height: Height(h),
            slot: slot(h),
            filter: b,
        })
        .collect();
    t.put(&recs).unwrap();
}

fn set_file_hwm(path: &Path, hwm: u64) {
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    f.set_len(hwm.max(FILE_HEADER_LEN as u64)).unwrap();
    let mut hdr = [0u8; FILE_HEADER_LEN];
    f.seek(SeekFrom::Start(0)).unwrap();
    f.read_exact(&mut hdr).unwrap();
    hdr[8..16].copy_from_slice(&hwm.to_le_bytes());
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(&hdr).unwrap();
}

#[test]
fn filter_at_height_reads_only_its_record_and_survives_reopen() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert_eq!(t.next_height(), Height(0));
    assert!(t.filter(Height(0)).unwrap().is_none());
    put_range(&t, 0, 9);
    assert_eq!(t.next_height(), Height(10));
    drop(t);

    // Scribble over every other record's body bytes: a lookup must not
    // walk earlier records to find its own.
    let body = BlockFilterTable::seg_dirs(&dir).body_path(0);
    let mut raw = fs::read(&body).unwrap();
    let start7 = FILE_HEADER_LEN + (0..7).map(|h| 3 + h).sum::<usize>();
    let len7 = 3 + 7;
    for (i, b) in raw.iter_mut().enumerate().skip(FILE_HEADER_LEN) {
        if !(start7..start7 + len7).contains(&i) {
            *b = 0xee;
        }
    }
    fs::write(&body, &raw).unwrap();

    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert_eq!(t.next_height(), Height(10));
    let (bytes, s) = t.filter(Height(7)).unwrap().unwrap();
    assert_eq!(bytes, vec![7u8; 10]);
    assert_eq!(s, slot(7));
    assert_eq!(t.slot(Height(9)).unwrap(), Some(slot(9)));
    assert_eq!(
        t.slots(Height(3), Height(9)).unwrap().unwrap(),
        (3..=9).map(slot).collect::<Vec<_>>()
    );
    assert!(t.slots(Height(3), Height(10)).unwrap().is_none());
    assert!(
        t.slots(Height(9), Height(3)).unwrap().is_none(),
        "start after end is empty"
    );
    let run = t.filters(Height(6), Height(8)).unwrap().unwrap();
    assert_eq!(
        run[1],
        (vec![7u8; 10], slot(7)),
        "range read matches single"
    );
    assert!(t.slot(Height(10)).unwrap().is_none());
    let gap = t.put(&[BlockFilterRecord {
        height: Height(11),
        slot: slot(11),
        filter: &[1],
    }]);
    assert!(matches!(gap, Err(StoreError::Corrupt(m)) if m.contains("next height")));
}

/// Stretch record 0 in segment 0 so its body ends at `end` (with optional
/// sparse tail bytes past `end` so writes near `u32::MAX` do not fallocate).
fn stretch_seg0_to(dir: &Path, end: u64, spare_bytes: u64) {
    let dirs = BlockFilterTable::seg_dirs(dir);
    let len = (end - FILE_HEADER_LEN as u64) as u32;
    let mut raw = fs::read(dirs.idx_path(0)).unwrap();
    raw[FILE_HEADER_LEN + 4..FILE_HEADER_LEN + 8].copy_from_slice(&len.to_le_bytes());
    fs::write(dirs.idx_path(0), &raw).unwrap();
    let body = dirs.body_path(0);
    set_file_hwm(&body, end);
    if spare_bytes > 0 {
        fs::OpenOptions::new()
            .write(true)
            .open(&body)
            .unwrap()
            .set_len(end + spare_bytes)
            .unwrap();
    }
}

/// Slot roundtrip, repair_body (replaced slot unchanged + multi-sector in-place
/// rewrite), and verifying puts arm no guard mark.
#[test]
fn repair_body_slot_roundtrip_and_no_guard_mark() {
    let row = decode_slot(&encode_slot(9, 40, &slot(3)));
    assert_eq!((row.off, row.len, row.slot), (9, 40, slot(3)));

    // Same-length body for a replaced slot leaves the live row unchanged.
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 3);
    assert!(!dir.join("guard").exists(), "a put armed a mark");
    assert_eq!(t.next_height(), Height(4));
    let (before, live) = t.filter(Height(1)).unwrap().unwrap();
    let other = BlockFilterSlot {
        header_fk: Fk(999),
        ..live
    };
    assert_ne!(other, live);
    assert!(!t
        .repair_body(Height(1), &other, &vec![0xab; before.len()])
        .unwrap());
    assert_eq!(t.filter(Height(1)).unwrap().unwrap(), (before, live));

    // Multi-sector repair rewrites a whole filter in place.
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    let big = vec![0x31u8; 1_500];
    t.put(&[BlockFilterRecord {
        height: Height(0),
        slot: slot(0),
        filter: &big,
    }])
    .unwrap();
    let fixed = vec![0x32u8; big.len()];
    assert!(t.repair_body(Height(0), &slot(0), &fixed).unwrap());
    assert_eq!(t.filter(Height(0)).unwrap().unwrap(), (fixed, slot(0)));
}

/// Checkpoint headers are heights 1000, 2000, … and nothing in between.
#[test]
fn checkpoint_headers_are_every_thousandth_slot() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 2_500);
    assert_eq!(
        t.checkpoint_headers(Height(999)).unwrap(),
        Some(Vec::<[u8; 32]>::new())
    );
    assert_eq!(
        t.checkpoint_headers(Height(2_500)).unwrap(),
        Some(vec![slot(1_000).filter_header, slot(2_000).filter_header])
    );
    assert!(t.checkpoint_headers(Height(2_501)).unwrap().is_none());
}

/// Crash states a live session cannot produce on demand: a commit that
/// synced body bytes but not its slots, then an idx HWM covering a slot
/// whose record is cut short. Open keeps the committed prefix each time.
#[test]
fn open_keeps_the_committed_prefix_after_torn_commits() {
    let dir = tmp_dir();
    let body = BlockFilterTable::seg_dirs(&dir).body_path(0);
    let end_of = |h: u64| FILE_HEADER_LEN as u64 + (0..=h).map(|i| 3 + i).sum::<u64>();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 4);
    drop(t);

    set_file_hwm(&body, end_of(4) + 50);
    {
        let mut f = fs::OpenOptions::new().write(true).open(&body).unwrap();
        f.seek(SeekFrom::Start(end_of(4))).unwrap();
        f.write_all(&[0xab; 50]).unwrap();
    }
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert_eq!(t.next_height(), Height(5));
    assert_eq!(t.filter(Height(4)).unwrap().unwrap().0, vec![4u8; 7]);
    put_range(&t, 5, 5);
    assert_eq!(t.filter(Height(5)).unwrap().unwrap().0, vec![5u8; 8]);
    drop(t);

    set_file_hwm(&body, end_of(2) + 1);
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert_eq!(t.next_height(), Height(3), "record 3 is torn");
    put_range(&t, 3, 4);
    assert_eq!(t.filter(Height(4)).unwrap().unwrap().0, vec![4u8; 7]);
}

/// Segment-rolling boundaries at `u32::MAX` (stays in open segment),
/// `u32::MAX + 1` (rolls immediately + cross-segment read + truncate drops seg 1),
/// and mid-batch roll when the second record passes `u32::MAX`.
#[test]
fn segment_roll_u32_max_boundary_and_mid_batch() {
    // 1. Start at u32::MAX exactly still fits in segment 0.
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 0);
    drop(t);
    stretch_seg0_to(&dir, u64::from(u32::MAX), 1 << 20);
    let dirs = BlockFilterTable::seg_dirs(&dir);
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert_eq!(t.next_height(), Height(1));
    put_range(&t, 1, 1);
    assert!(!dirs.body_path(1).exists());
    assert_eq!(t.filter(Height(1)).unwrap().unwrap().0, vec![1u8; 4]);

    // 2. Start at u32::MAX + 1 rolls to segment 1, supports cross-segment slots,
    // and truncate_through(Some(Height(0))) removes segment 1.
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 0);
    drop(t);
    stretch_seg0_to(&dir, u64::from(u32::MAX) + 1, 0);
    let dirs = BlockFilterTable::seg_dirs(&dir);
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert_eq!(t.next_height(), Height(1));
    put_range(&t, 1, 2);
    assert!(dirs.body_path(1).is_file());
    assert_eq!(
        t.filters(Height(1), Height(2)).unwrap().unwrap(),
        vec![(vec![1u8; 4], slot(1)), (vec![2u8; 5], slot(2))]
    );
    assert_eq!(
        t.slots(Height(0), Height(2)).unwrap().unwrap(),
        (0..=2).map(slot).collect::<Vec<_>>()
    );
    t.truncate_through(Some(Height(0))).unwrap();
    assert!(!dirs.body_path(1).exists());
    assert_eq!(t.next_height(), Height(1));
    // A cut that fails in segment 0 has already dropped segment 1.
    #[cfg(debug_assertions)]
    {
        put_range(&t, 1, 2);
        let first = t.inner.read().unwrap().segs[0].idx.io_handle();
        rbitcoin_store::io_handle::arm_fail_flush(first, 1);
        assert!(t.truncate_through(None).is_err());
        drop(t);
        let t = BlockFilterTable::open_or_create(&dir).unwrap();
        assert_eq!(t.next_height(), Height(0));
    }

    // 3. Record ending 3 bytes before u32::MAX rolls mid-batch after height 1.
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 0);
    drop(t);
    stretch_seg0_to(&dir, u64::from(u32::MAX - 3), 1 << 20);
    let dirs = BlockFilterTable::seg_dirs(&dir);
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert_eq!(t.next_height(), Height(1));
    put_range(&t, 1, 3);
    assert!(dirs.body_path(1).is_file());
    assert_eq!(t.filter(Height(1)).unwrap().unwrap().0, vec![1u8; 4]);
    assert_eq!(t.filter(Height(2)).unwrap().unwrap().0, vec![2u8; 5]);
    assert_eq!(t.filter(Height(3)).unwrap().unwrap().0, vec![3u8; 6]);
    assert_eq!(t.next_height(), Height(4));
    assert_eq!(
        t.filters(Height(1), Height(2)).unwrap().unwrap(),
        vec![(vec![1u8; 4], slot(1)), (vec![2u8; 5], slot(2))]
    );
    t.truncate_through(Some(Height(2))).unwrap();
    assert_eq!(t.next_height(), Height(3));
    assert_eq!(t.filter(Height(1)).unwrap().unwrap().0, vec![1u8; 4]);
    assert_eq!(t.filter(Height(2)).unwrap().unwrap().0, vec![2u8; 5]);
    assert!(dirs.body_path(1).is_file());
}

/// Recovery from empty half-created/headerless newest pairs and failed pair or
/// first-table creates.
#[test]
fn open_recovers_empty_newest_pair_and_failed_create() {
    // 1. Half-created newest pair (missing body) is dropped on open.
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 2);
    drop(t);
    let dirs = BlockFilterTable::seg_dirs(&dir);
    drop(dirs.create(1, 3).unwrap());
    fs::remove_file(dirs.body_path(1)).unwrap();
    let t = BlockFilterTable::open_or_create(&dir).expect("half-created newest pair");
    assert_eq!(t.next_height(), Height(3));
    assert!(!dirs.idx_path(1).exists());
    assert_eq!(
        t.filters(Height(2), Height(2)).unwrap().unwrap(),
        vec![(vec![2u8; 5], slot(2))]
    );

    // 2. Newest pair with zeroed body header or 0-byte idx is dropped and recreatable.
    drop(t);
    drop(dirs.create(1, 3).unwrap());
    zero_header(&dirs.body_path(1));
    let t = BlockFilterTable::open(&dir).expect("newest pair with zeroed body header");
    assert_eq!(t.next_height(), Height(3));
    assert!(!dirs.idx_path(1).exists());
    drop(dirs.create(1, 3).expect("recreate pair 1"));
    fs::OpenOptions::new()
        .write(true)
        .open(dirs.idx_path(1))
        .unwrap()
        .set_len(0)
        .unwrap();
    drop(t);
    let t = BlockFilterTable::open(&dir).expect("newest pair with 0-byte idx");
    assert_eq!(t.next_height(), Height(3));
    assert!(!dirs.body_path(1).exists());
    drop(t);

    // 3. Failed pair create leaves no idx file, so a subsequent create succeeds.
    let dir = tmp_dir();
    drop(BlockFilterTable::open_or_create(&dir).unwrap());
    let dirs = BlockFilterTable::seg_dirs(&dir);
    fs::create_dir_all(dirs.body_path(1)).unwrap();
    assert!(dirs.create(1, 0).is_err());
    assert!(!dirs.idx_path(1).exists());
    fs::remove_dir(dirs.body_path(1)).unwrap();
    drop(dirs.create(1, 0).expect("retry pair create"));

    // 4. Failed first create leaves no meta, so open_or_create retries cleanly.
    let dir = tmp_dir();
    let dirs = BlockFilterTable::seg_dirs(&dir);
    fs::create_dir_all(dirs.body_path(0)).unwrap();
    assert!(BlockFilterTable::create(&dir).is_err());
    assert!(!BlockFilterTable::meta_path(&dir).exists());
    let t = BlockFilterTable::open_or_create(&dir).expect("retried create");
    put_range(&t, 0, 1);
    drop(t);
    assert_eq!(
        BlockFilterTable::open_or_create(&dir)
            .unwrap()
            .next_height(),
        Height(2)
    );
}

/// Failed put or truncate poisons further puts/repairs until reopen and keeps
/// the failed height out of the read watermark.
#[test]
#[cfg(debug_assertions)]
fn failed_put_and_truncate_poison_writes_and_hold_watermark() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 0);
    let (bytes0, slot0) = t.filter(Height(0)).unwrap().unwrap();
    fail_next_idx_sync(&t);
    assert!(t
        .put(&[BlockFilterRecord {
            height: Height(1),
            slot: slot(1),
            filter: &[1, 1, 1, 1],
        }])
        .is_err());
    assert_eq!(t.next_height(), Height(1));
    assert!(t.slot(Height(1)).unwrap().is_none());
    assert_eq!(t.slot(Height(0)).unwrap(), Some(slot(0)));
    assert!(matches!(
        t.put(&[BlockFilterRecord {
            height: Height(1),
            slot: slot(1),
            filter: &[9, 9, 9, 9],
        }]),
        Err(StoreError::Rejected(msg)) if msg.contains("reopen")
    ));
    assert!(matches!(
        t.repair_body(Height(0), &slot0, &bytes0),
        Err(StoreError::Rejected(_))
    ));
    assert_eq!(t.filter(Height(0)).unwrap().unwrap().0, vec![0u8; 3]);
    drop(t);
    assert_eq!(
        BlockFilterTable::open(&dir).unwrap().next_height(),
        Height(1)
    );

    // Failed truncate body cut poisons puts until reopen fits the two lengths.
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 3);
    {
        let inner = t.inner.read().unwrap();
        rbitcoin_store::io_handle::arm_fail_flush(inner.segs.last().unwrap().body.io_handle(), 1);
    }
    assert!(t.truncate_through(Some(Height(0))).is_err());
    let next = t.next_height();
    assert!(matches!(
        t.put(&[BlockFilterRecord {
            height: next,
            slot: slot(next.0),
            filter: &[1, 1, 1, 1],
        }]),
        Err(StoreError::Rejected(_))
    ));
    drop(t);
    let t = BlockFilterTable::open(&dir).unwrap();
    assert_eq!(t.next_height(), Height(1));
    assert_eq!(t.filter(Height(0)).unwrap().unwrap().0, vec![0u8; 3]);
}

#[cfg(debug_assertions)]
fn fail_next_idx_sync(t: &BlockFilterTable) {
    let inner = t.inner.read().unwrap();
    let idx = &inner.segs.last().unwrap().idx;
    rbitcoin_store::io_handle::arm_fail_sync(idx.io_handle(), 1);
}

/// A crash can leave the body length durable and the idx length old. Open
/// cuts the body back to the idx, and the next put lands at the cut.
#[test]
#[cfg(debug_assertions)]
fn open_cuts_a_body_length_published_before_its_idx() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 0);
    let idx_path = {
        let inner = t.inner.read().unwrap();
        let idx = &inner.segs.last().unwrap().idx;
        rbitcoin_store::io_handle::arm_fail_flush(idx.io_handle(), 1);
        idx.path().to_path_buf()
    };
    let mut old_header = [0u8; FILE_HEADER_LEN];
    fs::File::open(&idx_path)
        .unwrap()
        .read_exact(&mut old_header)
        .unwrap();
    assert!(t
        .put(&[BlockFilterRecord {
            height: Height(1),
            slot: slot(1),
            filter: &[1, 1, 1, 1],
        }])
        .is_err());
    drop(t);
    // The idx length pwrite never reached the disk.
    let mut idx = fs::OpenOptions::new().write(true).open(&idx_path).unwrap();
    idx.write_all(&old_header).unwrap();
    drop(idx);
    let t = BlockFilterTable::open(&dir).unwrap();
    assert_eq!(t.next_height(), Height(1));
    t.put(&[BlockFilterRecord {
        height: Height(1),
        slot: slot(1),
        filter: &[7, 7],
    }])
    .unwrap();
    drop(t);
    let t = BlockFilterTable::open(&dir).unwrap();
    assert_eq!(t.filter(Height(1)).unwrap().unwrap().0, vec![7, 7]);
    assert_eq!(t.filter(Height(0)).unwrap().unwrap().0, vec![0u8; 3]);
}

/// A reader of a committed height does not wait for a put's syncs: the put
/// is paused inside its commit, after the syncs and before any length moves,
/// while the read runs.
#[cfg(debug_assertions)]
#[test]
fn a_committed_filter_reads_during_a_put() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 0);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let t = &t;
        let putting = scope.spawn(move || {
            rbitcoin_store::page_guard::set_commit_hook(Some(Box::new(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
                Ok(())
            })));
            t.put(&[BlockFilterRecord {
                height: Height(1),
                slot: slot(1),
                filter: &[1, 1, 1, 1],
            }])
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the put never reached its commit");
        let (tx, rx) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let _ = tx.send(t.slot(Height(0)).map(|s| s.is_some()));
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(2));
        let _ = release_tx.send(());
        assert!(
            matches!(got, Ok(Ok(true))),
            "a committed read waited for the put's commit: {got:?}"
        );
        putting.join().unwrap().unwrap();
    });
    assert_eq!(t.next_height(), Height(2));
}

/// A put whose writes all go to a pair it rolls, and whose commit fails,
/// still makes the next put wait for reopen.
#[cfg(debug_assertions)]
#[test]
fn a_failed_put_into_a_rolled_pair_refuses_the_next_put() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 0);
    drop(t);
    // Record 0 now ends one past u32::MAX, so the next put rolls a pair.
    let big = u32::MAX - FILE_HEADER_LEN as u32 + 1;
    let idx = BlockFilterTable::seg_dirs(&dir).idx_path(0);
    let mut raw = fs::read(&idx).unwrap();
    raw[FILE_HEADER_LEN + 4..FILE_HEADER_LEN + 8].copy_from_slice(&big.to_le_bytes());
    fs::write(&idx, &raw).unwrap();
    set_file_hwm(
        &BlockFilterTable::seg_dirs(&dir).body_path(0),
        u64::from(u32::MAX) + 1,
    );
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    rbitcoin_store::page_guard::set_commit_hook(Some(Box::new(|| {
        Err(StoreError::Corrupt("injected commit failure"))
    })));
    let rec = |h: u32| BlockFilterRecord {
        height: Height(h),
        slot: slot(h),
        filter: &[1, 1, 1, 1],
    };
    assert!(t.put(&[rec(1)]).is_err());
    match t.put(&[rec(1)]) {
        Err(StoreError::Rejected(m)) => assert!(m.contains("reopen"), "{m}"),
        other => panic!("a put after a failed rolled put: {other:?}"),
    }
}

/// Table creation syncs meta/idx/body directories, and rolling a segment pair
/// syncs each header before its containing directory.
#[cfg(all(unix, debug_assertions))]
#[test]
fn create_and_pair_roll_sync_their_directories() {
    let dir = tmp_dir();
    rbitcoin_store::file::arm_fsync_dir_trace();
    let _t = BlockFilterTable::create(&dir).unwrap();
    let synced = rbitcoin_store::file::take_fsynced_dirs();
    for want in [
        dir.to_path_buf(),
        BlockFilterTable::idx_dir(&dir),
        BlockFilterTable::body_dir(&dir),
    ] {
        assert!(
            synced.contains(&want),
            "{} not synced: {synced:?}",
            want.display()
        );
    }

    let dirs = BlockFilterTable::seg_dirs(&dir);
    rbitcoin_store::file::arm_fsync_dir_trace();
    let _pair = dirs.create(1, 0).unwrap();
    let synced = rbitcoin_store::file::take_fsynced_dirs();
    assert!(synced.contains(&dirs.idx) && synced.contains(&dirs.body));
    for (file, parent) in [
        (dirs.idx_path(1), &dirs.idx),
        (dirs.body_path(1), &dirs.body),
    ] {
        let file_at = synced.iter().position(|p| p == &file);
        let dir_at = synced.iter().position(|p| p == parent);
        assert!(
            matches!((file_at, dir_at), (Some(f), Some(d)) if f < d),
            "{} not synced before dir: {synced:?}",
            file.display()
        );
    }
}

/// A put that extends pair 0 and rolls pair 1 publishes pair 0's body length
/// before its idx length. A crash between them leaves pair 0's body past its
/// last row and pair 1 empty. Open fits pair 0 too, so a cut back to pair 0
/// and the next put land at the end of its last row. Small files stand in
/// for a 4 GiB pair 0: the fit does not depend on the roll offset.
#[test]
fn open_fits_the_last_populated_pair_before_an_empty_one() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 2);
    drop(t);
    let dirs = BlockFilterTable::seg_dirs(&dir);
    let end = HDR + (3 + 4 + 5);
    set_file_hwm(&dirs.body_path(0), end + 9);
    drop(dirs.create(1, 3).unwrap());

    let t = BlockFilterTable::open(&dir).unwrap();
    assert_eq!(t.next_height(), Height(3));
    put_range(&t, 3, 3);
    t.truncate_through(Some(Height(2))).unwrap();
    put_range(&t, 3, 4);
    drop(t);
    let t = BlockFilterTable::open(&dir).unwrap();
    assert_eq!(t.next_height(), Height(5));
    assert_eq!(
        t.filters(Height(2), Height(4)).unwrap().unwrap(),
        vec![
            (vec![2u8; 5], slot(2)),
            (vec![3u8; 6], slot(3)),
            (vec![4u8; 7], slot(4)),
        ]
    );
}

/// Overwrite the header of `path` with zeros: a name the directory
/// kept whose header never reached the disk.
fn zero_header(path: &Path) {
    let mut f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.write_all(&[0u8; FILE_HEADER_LEN]).unwrap();
}

/// Open refuses missing files below the newest pair, bad headers in pairs with
/// rows or a successor, and missing files beside published rows — deleting nothing.
#[test]
fn open_refuses_corrupt_or_missing_segment_files() {
    // 1. Missing body in pair 1 below newest pair 2 is Corrupt("incomplete").
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 0);
    drop(t);
    let dirs = BlockFilterTable::seg_dirs(&dir);
    drop(dirs.create(1, 1).unwrap());
    drop(dirs.create(2, 1).unwrap());
    fs::remove_file(dirs.body_path(1)).unwrap();
    assert!(matches!(
        BlockFilterTable::open_or_create(&dir),
        Err(StoreError::Corrupt(m)) if m.contains("incomplete")
    ));

    // 2. Bad header in pair 0 with rows or with successor pair 1 refuses and keeps both files.
    for with_rows in [true, false] {
        let dir = tmp_dir();
        let t = BlockFilterTable::open_or_create(&dir).unwrap();
        if with_rows {
            put_range(&t, 0, 2);
        }
        drop(t);
        let dirs = BlockFilterTable::seg_dirs(&dir);
        if !with_rows {
            drop(dirs.create(1, 0).unwrap());
        }
        zero_header(&dirs.body_path(0));
        assert!(BlockFilterTable::open(&dir).is_err());
        assert!(dirs.idx_path(0).exists() && dirs.body_path(0).exists());
    }

    // 3. Missing either body or idx beside published rows refuses and keeps survivor.
    for drop_body in [true, false] {
        let dir = tmp_dir();
        let t = BlockFilterTable::open_or_create(&dir).unwrap();
        put_range(&t, 0, 2);
        drop(t);
        let dirs = BlockFilterTable::seg_dirs(&dir);
        if drop_body {
            fs::remove_file(dirs.body_path(0)).unwrap();
            assert!(BlockFilterTable::open(&dir).is_err());
            assert!(dirs.idx_path(0).exists());
        } else {
            fs::remove_file(dirs.idx_path(0)).unwrap();
            assert!(BlockFilterTable::open(&dir).is_err());
            assert!(dirs.body_path(0).exists());
        }
    }
}

/// A presence check that fails is not a missing file: open returns the error
/// and keeps the pair. A regular file where the body directory goes makes
/// every body path fail to stat with `ENOTDIR`.
#[cfg(unix)]
#[test]
fn open_keeps_a_pair_whose_files_it_cannot_stat() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 2);
    drop(t);
    let body_dir = BlockFilterTable::body_dir(&dir);
    let aside = dir.join("body.aside");
    fs::rename(&body_dir, &aside).unwrap();
    fs::write(&body_dir, b"not a dir").unwrap();
    assert!(BlockFilterTable::open(&dir).is_err());
    let dirs = BlockFilterTable::seg_dirs(&dir);
    assert!(dirs.idx_path(0).exists(), "open unlinked a committed idx");
    fs::remove_file(&body_dir).unwrap();
    fs::rename(&aside, &body_dir).unwrap();
    let t = BlockFilterTable::open(&dir).unwrap();
    assert_eq!(t.next_height(), Height(3));
}

/// A filter put and a tweak put in one seal share three barriers. Both body
/// lengths are in their headers before either idx length is written.
#[cfg(debug_assertions)]
#[test]
fn a_filter_and_tweak_seal_is_three_barriers() {
    use rbitcoin_store::sp_tweaks::SpTweaksTable;
    let dir = tmp_dir();
    let filters = BlockFilterTable::open_or_create(&dir).unwrap();
    let tweaks = SpTweaksTable::create(&dir, Height(0)).unwrap();
    let filter_dirs = BlockFilterTable::seg_dirs(&dir);
    let paths = vec![
        filter_dirs.body_path(0),
        filter_dirs.idx_path(0),
        SpTweaksTable::body_dir(&dir).join("000000"),
        SpTweaksTable::idx_dir(&dir).join("000000"),
    ];
    let body = vec![1u8, 2, 3];
    let recs = [BlockFilterRecord {
        height: Height(0),
        slot: slot(0),
        filter: &body,
    }];
    let mut tweak = [0u8; 33];
    tweak[0] = 0x02;
    let row = [Some(tweak)];
    let items = [(Height(0), row.as_slice())];
    rbitcoin_store::file::arm_sync_barrier_trace(&paths);
    seal_filter_and_tweak_puts(&filters, &recs, &tweaks, &items).unwrap();
    let barriers = rbitcoin_store::file::take_sync_barrier_trace();
    assert_eq!(barriers.len(), 3, "{barriers:?}");
    assert_eq!(barriers[0].synced.len(), 4, "{barriers:?}");
    assert!(
        barriers[0]
            .headers
            .iter()
            .all(|(_, len)| *len == FILE_HEADER_LEN as u64),
        "payload barrier wrote a length: {:?}",
        barriers[0].headers
    );
    let mut body_paths = vec![paths[0].clone(), paths[2].clone()];
    let mut idx_paths = vec![paths[1].clone(), paths[3].clone()];
    body_paths.sort();
    idx_paths.sort();
    let mut synced1 = barriers[1].synced.clone();
    let mut synced2 = barriers[2].synced.clone();
    synced1.sort();
    synced2.sort();
    assert_eq!(synced1, body_paths, "{barriers:?}");
    assert_eq!(synced2, idx_paths, "{barriers:?}");
    let old = FILE_HEADER_LEN as u64;
    let header = |path: &std::path::Path| {
        barriers[1]
            .headers
            .iter()
            .find(|(watched, _)| watched == path)
            .map(|(_, len)| *len)
            .unwrap_or(0)
    };
    assert!(header(&paths[0]) > old, "{barriers:?}");
    assert!(header(&paths[2]) > old, "{barriers:?}");
    assert_eq!(header(&paths[1]), old, "{barriers:?}");
    assert_eq!(header(&paths[3]), old, "{barriers:?}");
    assert_eq!(filters.next_height(), Height(1));
    assert_eq!(tweaks.next_height(), Height(1));
}

/// The tweak table has already rolled, so its live segment id is 1 and the
/// filter table is still on 0. This seal rolls neither. Both index lengths
/// still share the third wait.
#[cfg(debug_assertions)]
#[test]
fn different_segment_ids_still_seal_in_three_barriers() {
    use rbitcoin_store::sp_tweaks::SpTweaksTable;
    let dir = tmp_dir();
    let tweaks = SpTweaksTable::create(&dir, Height(0)).unwrap();
    tweaks.put_block(Height(0), &[None]).unwrap();
    tweaks.flush().unwrap();
    drop(tweaks);

    let tweak_dirs = SpTweaksTable::seg_dirs(&dir);
    let start = u32::MAX;
    set_file_hwm(&tweak_dirs.body_path(0), u64::from(start) + 1);
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(tweak_dirs.body_path(0))
            .unwrap();
        f.seek(SeekFrom::Start(u64::from(start))).unwrap();
        f.write_all(&[0u8]).unwrap();
    }
    {
        let mut raw = fs::read(tweak_dirs.idx_path(0)).unwrap();
        raw[FILE_HEADER_LEN..FILE_HEADER_LEN + 4].copy_from_slice(&start.to_le_bytes());
        fs::write(tweak_dirs.idx_path(0), &raw).unwrap();
    }
    let tweaks = SpTweaksTable::open(&dir).unwrap();
    tweaks
        .put_block(Height(1), &[None])
        .expect("next start rolls onto segment 1");
    assert!(tweak_dirs.body_path(1).is_file());

    let filters = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&filters, 0, 0);
    let filter_dirs = BlockFilterTable::seg_dirs(&dir);
    let paths = vec![
        filter_dirs.body_path(0),
        filter_dirs.idx_path(0),
        tweak_dirs.body_path(1),
        tweak_dirs.idx_path(1),
    ];
    let body = vec![1u8, 2, 3];
    let recs = [BlockFilterRecord {
        height: Height(1),
        slot: slot(1),
        filter: &body,
    }];
    let row = [None];
    let items = [(Height(2), row.as_slice())];
    rbitcoin_store::file::arm_sync_barrier_trace(&paths);
    seal_filter_and_tweak_puts(&filters, &recs, &tweaks, &items).unwrap();
    let barriers = rbitcoin_store::file::take_sync_barrier_trace();
    assert_eq!(barriers.len(), 3, "{barriers:?}");
    let mut idx_paths = vec![paths[1].clone(), paths[3].clone()];
    idx_paths.sort();
    let mut synced = barriers[2].synced.clone();
    synced.sort();
    assert_eq!(synced, idx_paths, "{barriers:?}");
}

/// A seal that rolls one table still syncs that table's earlier index
/// before it writes the new segment's index length. The other table's
/// index shares the earlier wait.
#[cfg(debug_assertions)]
#[test]
fn a_rolled_index_stays_behind_the_other_tables_index() {
    use rbitcoin_store::sp_tweaks::SpTweaksTable;
    let dir = tmp_dir();
    let tweaks = SpTweaksTable::create(&dir, Height(0)).unwrap();
    tweaks.put_block(Height(0), &[None]).unwrap();
    tweaks.flush().unwrap();
    drop(tweaks);
    let tweak_dirs = SpTweaksTable::seg_dirs(&dir);
    set_file_hwm(&tweak_dirs.body_path(0), u64::from(u32::MAX - 4));
    // Sparse room past the offset limit: the record lands without a grow,
    // which would reserve the whole ~4 GiB file (`fallocate` from 0).
    fs::OpenOptions::new()
        .write(true)
        .open(tweak_dirs.body_path(0))
        .unwrap()
        .set_len(u64::from(u32::MAX) + (1 << 20))
        .unwrap();
    let tweaks = SpTweaksTable::open(&dir).unwrap();
    let filters = BlockFilterTable::open_or_create(&dir).unwrap();
    let filter_dirs = BlockFilterTable::seg_dirs(&dir);
    let body = vec![9u8, 9];
    let recs = [BlockFilterRecord {
        height: Height(0),
        slot: slot(0),
        filter: &body,
    }];
    let fat: Vec<Option<[u8; 33]>> = vec![None; 20];
    let one = [None];
    let items = [(Height(1), fat.as_slice()), (Height(2), one.as_slice())];
    let paths = vec![
        filter_dirs.body_path(0),
        filter_dirs.idx_path(0),
        tweak_dirs.body_path(0),
        tweak_dirs.idx_path(0),
        tweak_dirs.body_path(1),
        tweak_dirs.idx_path(1),
    ];
    rbitcoin_store::file::arm_sync_barrier_trace(&paths);
    seal_filter_and_tweak_puts(&filters, &recs, &tweaks, &items).unwrap();
    let barriers = rbitcoin_store::file::take_sync_barrier_trace();
    // Creating the rolled pair syncs its new files before the commit.
    assert!(barriers.len() >= 4, "{barriers:?}");
    let seal = barriers.len() - 4;
    let header = |barrier: usize, path: &Path| -> u64 {
        barriers[barrier]
            .headers
            .iter()
            .find(|(watched, _)| watched == path)
            .map(|(_, len)| *len)
            .unwrap_or(0)
    };
    let old = FILE_HEADER_LEN as u64;
    assert!(header(seal + 2, &paths[1]) > old, "{barriers:?}");
    assert!(header(seal + 2, &paths[3]) > old, "{barriers:?}");
    assert_eq!(header(seal + 2, &paths[5]), old, "{barriers:?}");
    assert!(header(seal + 3, &paths[5]) > old, "{barriers:?}");
    let mut earlier = vec![paths[1].clone(), paths[3].clone()];
    earlier.sort();
    let mut synced = barriers[seal + 2].synced.clone();
    synced.sort();
    assert_eq!(synced, earlier, "{barriers:?}");
    assert_eq!(
        barriers[seal + 3].synced,
        vec![paths[5].clone()],
        "{barriers:?}"
    );
    assert!(tweak_dirs.body_path(1).is_file());
}

/// A `meta` that cannot be stat'd is not a missing `meta`. Open refuses and
/// keeps every filter row; with `meta` readable again the index opens whole.
#[cfg(unix)]
#[test]
fn open_or_create_keeps_an_index_whose_meta_cannot_be_stat() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 1);
    drop(t);
    let meta = BlockFilterTable::meta_path(&dir);
    let aside = dir.join("meta.aside");
    fs::rename(&meta, &aside).unwrap();
    // A link to itself: every stat of `meta` fails with ELOOP.
    std::os::unix::fs::symlink(&meta, &meta).unwrap();
    match BlockFilterTable::open_or_create(&dir) {
        Err(StoreError::Io { path, .. }) => assert_eq!(path, meta),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("open_or_create replaced an index it could not stat"),
    }
    fs::remove_file(&meta).unwrap();
    fs::rename(&aside, &meta).unwrap();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert_eq!(t.next_height(), Height(2));
    assert_eq!(t.filter(Height(1)).unwrap(), Some((vec![1u8; 4], slot(1))));
}

/// Neighborhood of short meta and `truncate_through` keep-slot cells.
#[test]
fn block_filter_short_meta_and_truncate_keep() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 4);
    t.truncate_through(Some(Height(2))).unwrap();
    assert_eq!(t.next_height(), Height(3));
    assert!(t.filter(Height(3)).unwrap().is_none());
    assert_eq!(t.filter(Height(2)).unwrap().unwrap().1, slot(2));
    drop(t);
    let meta = BlockFilterTable::meta_path(dir.path());
    let mut raw = fs::read(&meta).unwrap();
    raw.truncate(HDR as usize + 2);
    fs::write(&meta, &raw).unwrap();
    assert!(matches!(
        BlockFilterTable::open(dir.path()),
        Err(StoreError::Corrupt(m)) if m == "blockfilter.idx/meta short"
    ));
}

/// Damage an idx slot field below the newest rows, as bit rot would.
fn poke_slot(dir: &Path, slot_ix: u64, field_at: u64, v: u32) {
    let idx = BlockFilterTable::seg_dirs(dir).idx_path(0);
    let mut f = fs::OpenOptions::new().write(true).open(idx).unwrap();
    f.seek(SeekFrom::Start(HDR + slot_ix * SLOT + field_at))
        .unwrap();
    f.write_all(&v.to_le_bytes()).unwrap();
}

const PAST_BODY: u32 = 16 << 20;

/// Damaged slot offsets, broken interior lengths, and records over the 32 MiB
/// cap fail reads as `Corrupt` (issue 2364).
#[test]
fn damaged_slot_offsets_and_lengths_fail_reads() {
    // 1. Offset past body fails range read while unaffected height still reads.
    let dir = tmp_dir();
    put_range(&BlockFilterTable::open_or_create(&dir).unwrap(), 0, 3);
    poke_slot(&dir, 0, 0, PAST_BODY);
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert!(matches!(
        t.filters(Height(0), Height(3)),
        Err(StoreError::Corrupt(_))
    ));
    assert_eq!(t.filter(Height(2)).unwrap().unwrap().0, vec![2u8; 5]);

    // 2. Damaged len inside body breaks the run -> Corrupt.
    let dir = tmp_dir();
    put_range(&BlockFilterTable::open_or_create(&dir).unwrap(), 0, 3);
    poke_slot(&dir, 1, 4, 5);
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert!(matches!(
        t.filters(Height(0), Height(3)),
        Err(StoreError::Corrupt(_))
    ));

    // 3. Record longer than Core's 32 MiB MAX_SIZE is Corrupt even if body holds it.
    let dir = tmp_dir();
    put_range(&BlockFilterTable::open_or_create(&dir).unwrap(), 0, 3);
    let body = BlockFilterTable::seg_dirs(&dir).body_path(0);
    set_file_hwm(&body, 64 << 20);
    poke_slot(&dir, 3, 4, 40 << 20);
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    assert!(matches!(
        t.filters(Height(3), Height(3)),
        Err(StoreError::Corrupt(_))
    ));
}

/// Damaged kept, cut, or earlier slots neither grow the body nor move the
/// truncate cut below kept records.
#[test]
fn damaged_slots_do_not_corrupt_truncate_cut() {
    for (ix, at, v) in [
        (0u64, 4u64, PAST_BODY),
        (1, 0, PAST_BODY),
        (1, 0, HDR as u32),
        (1, 0, HDR as u32 + 5),
    ] {
        let dir = tmp_dir();
        put_range(&BlockFilterTable::open_or_create(&dir).unwrap(), 0, 3);
        poke_slot(&dir, ix, at, v);
        let t = BlockFilterTable::open_or_create(&dir).unwrap();
        t.truncate_through(Some(Height(0))).unwrap();
        assert_eq!(t.next_height(), Height(1), "slot {ix}");
        put_range(&t, 1, 1);
        let body = BlockFilterTable::seg_dirs(&dir).body_path(0);
        let len = fs::metadata(&body).unwrap().len();
        assert!(len < u64::from(PAST_BODY), "slot {ix}: body grew to {len}");
        assert_eq!(t.filter(Height(1)).unwrap().unwrap().0, vec![1u8; 4]);
        if ix == 1 {
            assert_eq!(t.filter(Height(0)).unwrap().unwrap().0, vec![0u8; 3], "{v}");
        }
    }

    // Kept slot damaged low does not cut earlier records.
    let dir = tmp_dir();
    put_range(&BlockFilterTable::open_or_create(&dir).unwrap(), 0, 9);
    poke_slot(&dir, 7, 0, HDR as u32 + 4);
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    t.truncate_through(Some(Height(7))).unwrap();
    assert_eq!(t.next_height(), Height(8));
    assert_eq!(t.filters(Height(0), Height(6)).unwrap().unwrap().len(), 7);
    put_range(&t, 8, 8);
    assert!(t.filter(Height(8)).unwrap().is_some());

    // Damaged slot below kept slot does not move an agreed cut.
    let dir = tmp_dir();
    put_range(&BlockFilterTable::open_or_create(&dir).unwrap(), 0, 9);
    poke_slot(&dir, 6, 4, 30);
    {
        let t = BlockFilterTable::open_or_create(&dir).unwrap();
        t.truncate_through(Some(Height(7))).unwrap();
        put_range(&t, 8, 8);
        assert_eq!(t.filters(Height(7), Height(8)).unwrap().unwrap().len(), 2);
    }
    assert_eq!(
        BlockFilterTable::open_or_create(&dir)
            .unwrap()
            .next_height(),
        Height(9)
    );
}

#[test]
fn trim_prealloc_releases_body_headroom_and_tightens_future_growth() {
    let dir = tmp_dir();
    let t = BlockFilterTable::open_or_create(&dir).unwrap();
    put_range(&t, 0, 3);
    let body_path = BlockFilterTable::seg_dirs(&dir).body_path(0);
    {
        let inner = t.read();
        inner.segs[0]
            .body
            .ensure_capacity_grow(8 * 1024 * 1024)
            .unwrap();
    }
    assert_eq!(fs::metadata(&body_path).unwrap().len(), 8 * 1024 * 1024);

    let released = t.trim_prealloc(true).unwrap();
    let trimmed_len = fs::metadata(&body_path).unwrap().len();
    assert!(released > 7 * 1024 * 1024, "released={released}");
    assert_eq!(trimmed_len % 4096, 0);
    assert!(trimmed_len <= 4096);

    let four = 4 * 1024 * 1024u64;
    {
        let inner = t.read();
        inner.segs[0].body.ensure_capacity_grow(four).unwrap();
    }
    assert_eq!(fs::metadata(&body_path).unwrap().len(), four + (1 << 20));
    t.trim_prealloc(true).unwrap();
    drop(t);

    let reopened = BlockFilterTable::open(&dir).unwrap();
    assert_eq!(reopened.next_height(), Height(4));
    assert_eq!(reopened.filter(Height(2)).unwrap().unwrap().0, vec![2u8; 5]);
}
