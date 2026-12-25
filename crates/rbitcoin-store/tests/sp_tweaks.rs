use rbitcoin_primitives::Height;
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::FILE_HEADER_LEN;
use rbitcoin_store::sp_tweaks::*;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

fn tmp_dir() -> rbitcoin_store::testutil::TempDir {
    rbitcoin_store::testutil::TempDir::labeled("sptweaks").unwrap()
}

fn set_file_hwm(path: &Path, hwm: u64) {
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let hwm_len = hwm.max(FILE_HEADER_LEN as u64);
    f.set_len(hwm_len).unwrap();
    // Grow fallocates from offset 0, so leave sparse capacity past the HWM
    // or a write near u32::MAX allocates the whole 4 GiB hole.
    f.set_len(hwm_len + (1 << 20)).unwrap();
    let mut hdr = [0u8; FILE_HEADER_LEN];
    f.seek(SeekFrom::Start(0)).unwrap();
    f.read_exact(&mut hdr).unwrap();
    hdr[8..16].copy_from_slice(&hwm.to_le_bytes());
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(&hdr).unwrap();
}

/// Height 0 is a one-byte `None` ending at `next_start`, so the next put
/// begins there. `next_start` may sit on `u32::MAX` without filling the hole.
fn reopen_with_next_start(dir: &Path, next_start: u64) -> SpTweaksTable {
    let t = SpTweaksTable::create(dir, Height(0)).unwrap();
    t.put_block(Height(0), &[None]).unwrap();
    t.flush().unwrap();
    drop(t);
    let body = SpTweaksTable::seg_dirs(dir).body_path(0);
    let idx = SpTweaksTable::seg_dirs(dir).idx_path(0);
    set_file_hwm(&body, next_start);
    let at = next_start - 1;
    {
        let mut f = fs::OpenOptions::new().write(true).open(&body).unwrap();
        f.seek(SeekFrom::Start(at)).unwrap();
        f.write_all(&[0u8]).unwrap();
    }
    {
        let mut raw = fs::read(&idx).unwrap();
        raw[FILE_HEADER_LEN..FILE_HEADER_LEN + 4].copy_from_slice(&(at as u32).to_le_bytes());
        fs::write(&idx, &raw).unwrap();
    }
    let t = SpTweaksTable::open(dir).unwrap();
    assert_eq!(t.get_block(Height(0), 1).unwrap(), Some(vec![None]));
    t
}

fn sample_tweak(prefix: u8, tail: u8) -> [u8; 33] {
    let mut t = [0u8; 33];
    t[0] = prefix;
    t[32] = tail;
    t
}

/// Put/get roundtrip, body/idx layout encoding, sync flags, multi-block
/// concatenation, `read_offs_run`, and verifying puts arm no guard mark.
#[test]
fn put_get_encoding_sync_and_no_guard_mark() {
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    let tweak = sample_tweak(0x02, 0xab);
    t.put_block(Height(0), &[None, Some(tweak), None]).unwrap();
    assert!(!dir.join("guard").exists(), "a tweak put armed a mark");
    assert_eq!(
        t.get_block(Height(0), 3).unwrap().expect("present"),
        vec![None, Some(tweak), None]
    );
    let want = SpTweaksTable::encode_records(&[None, Some(tweak), None]);
    assert_eq!((want.len(), want[0], want[1]), (36, 0, 33));
    let raw = fs::read(SpTweaksTable::seg_dirs(&dir).body_path(0)).unwrap();
    let pub_len = t.body_logical_len() as usize;
    assert_eq!(pub_len, FILE_HEADER_LEN + want.len());
    assert_eq!(&raw[FILE_HEADER_LEN..pub_len], want.as_slice());

    let idx = fs::read(SpTweaksTable::seg_dirs(&dir).idx_path(0)).unwrap();
    assert_eq!(
        u64::from_le_bytes(idx[8..16].try_into().unwrap()) as usize,
        FILE_HEADER_LEN + 4
    );
    assert_eq!(
        u32::from_le_bytes(
            idx[FILE_HEADER_LEN..FILE_HEADER_LEN + 4]
                .try_into()
                .unwrap()
        ),
        FILE_HEADER_LEN as u32
    );

    // Multi-height put_blocks: body concatenation, idx offsets, sync flags, and read_offs_run.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    let (a, b) = (sample_tweak(0x02, 0xaa), sample_tweak(0x03, 0xbb));
    t.put_blocks(&[
        (Height(0), &[None, Some(a)] as &[Option<[u8; 33]>]),
        (Height(1), &[None]),
        (Height(2), &[Some(b), None]),
    ])
    .unwrap();
    assert_eq!(t.next_height(), Height(3));
    assert_eq!(
        t.get_block(Height(0), 2).unwrap().unwrap(),
        vec![None, Some(a)]
    );
    assert_eq!(t.get_block(Height(1), 1).unwrap().unwrap(), vec![None]);
    assert_eq!(
        t.get_block(Height(2), 2).unwrap().unwrap(),
        vec![Some(b), None]
    );

    let blob0 = SpTweaksTable::encode_records(&[None, Some(a)]);
    let blob1 = SpTweaksTable::encode_records(&[None]);
    let blob2 = SpTweaksTable::encode_records(&[Some(b), None]);
    let want: Vec<u8> = [blob0.as_slice(), blob1.as_slice(), blob2.as_slice()].concat();
    let raw = fs::read(SpTweaksTable::seg_dirs(&dir).body_path(0)).unwrap();
    let pub_len = t.body_logical_len() as usize;
    assert_eq!(pub_len, FILE_HEADER_LEN + want.len());
    assert_eq!(&raw[FILE_HEADER_LEN..pub_len], want.as_slice());

    let idx = fs::read(SpTweaksTable::seg_dirs(&dir).idx_path(0)).unwrap();
    assert_eq!(
        u64::from_le_bytes(idx[8..16].try_into().unwrap()) as usize,
        FILE_HEADER_LEN + 12
    );
    let off = |i: usize| {
        u32::from_le_bytes(
            idx[FILE_HEADER_LEN + i * 4..FILE_HEADER_LEN + (i + 1) * 4]
                .try_into()
                .unwrap(),
        )
    };
    assert_eq!(off(0), FILE_HEADER_LEN as u32);
    assert_eq!(off(1), off(0) + blob0.len() as u32);
    assert_eq!(off(2), off(1) + blob1.len() as u32);

    let g = t.lock();
    let seg = &g.segs[0];
    assert!(!seg.body.pending_sync() && !seg.idx.pending_sync());
    let (starts, end) = SpTweaksTable::read_offs_run(seg, 0, 1).unwrap();
    assert_eq!(
        (starts, end),
        (vec![FILE_HEADER_LEN as u32], u64::from(off(1)))
    );
    let (starts, end) = SpTweaksTable::read_offs_run(seg, 2, 1).unwrap();
    assert_eq!((starts, end), (vec![off(2)], seg.body.logical_len()));
    assert!(matches!(
        SpTweaksTable::read_offs_run(seg, 0, 4),
        Err(StoreError::Corrupt(m)) if m.contains("run past segment")
    ));
}

/// Segment rolling boundaries at `u32::MAX` (stays on seg 0), past `u32::MAX`,
/// body extending past 4 GiB when start fits, mid-batch roll, and dropped roll rebase.
#[test]
fn segment_roll_at_and_past_u32_max_and_mid_batch() {
    // 1. Next start == u32::MAX still fits on segment 0.
    let dir = tmp_dir();
    let t = reopen_with_next_start(&dir, u64::from(u32::MAX));
    t.put_block(Height(1), &[None]).unwrap();
    assert!(!SpTweaksTable::seg_dirs(&dir).body_path(1).is_file());
    assert_eq!(t.get_block(Height(1), 1).unwrap(), Some(vec![None]));
    assert_eq!(t.next_height(), Height(2));

    // 2. Next start == u32::MAX + 1 rolls to segment 1.
    let dir = tmp_dir();
    let t = reopen_with_next_start(&dir, u64::from(u32::MAX) + 1);
    t.put_block(Height(1), &[None, None]).unwrap();
    assert!(SpTweaksTable::seg_dirs(&dir).body_path(1).is_file());
    assert_eq!(
        t.get_block(Height(1), 2).unwrap().unwrap(),
        vec![None, None]
    );
    assert_eq!(t.get_block(Height(0), 1).unwrap().unwrap(), vec![None]);

    // 3. Start < u32::MAX may extend body past 4 GiB; next start > u32::MAX rolls.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    t.put_block(Height(0), &[None]).unwrap();
    t.flush().unwrap();
    drop(t);
    set_file_hwm(
        &SpTweaksTable::seg_dirs(&dir).body_path(0),
        u64::from(u32::MAX - 8),
    );
    let t = SpTweaksTable::open(&dir).unwrap();
    let fat: Vec<Option<[u8; 33]>> = vec![None; 32];
    t.put_block(Height(1), &fat).unwrap();
    assert!(t.body_logical_len() > u32::MAX as u64);
    assert_eq!(t.get_block(Height(1), 32).unwrap().unwrap(), fat);
    t.put_block(Height(2), &[None]).unwrap();
    assert!(SpTweaksTable::seg_dirs(&dir).body_path(1).is_file());
    assert_eq!(t.get_block(Height(2), 1).unwrap().unwrap(), vec![None]);
    assert_eq!(t.get_block(Height(1), 32).unwrap().unwrap(), fat);

    // 4. Mid-batch roll on a fresh single-segment table.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    t.put_block(Height(0), &[None]).unwrap();
    t.flush().unwrap();
    drop(t);
    set_file_hwm(
        &SpTweaksTable::seg_dirs(&dir).body_path(0),
        u64::from(u32::MAX - 4),
    );
    let t = SpTweaksTable::open(&dir).unwrap();
    let fat: Vec<Option<[u8; 33]>> = vec![None; 20];
    t.put_blocks(&[
        (Height(1), fat.as_slice()),
        (Height(2), &[None] as &[Option<[u8; 33]>]),
        (Height(3), &[None, None]),
    ])
    .unwrap();
    assert!(SpTweaksTable::seg_dirs(&dir).body_path(1).is_file());
    assert_eq!(t.get_block(Height(1), 20).unwrap().unwrap(), fat);
    assert_eq!(t.get_block(Height(2), 1).unwrap().unwrap(), vec![None]);
    assert_eq!(
        t.get_block(Height(3), 2).unwrap().unwrap(),
        vec![None, None]
    );
    assert_eq!(t.next_height(), Height(4));

    // 5. Dropped staged roll rebases the empty rolled pair before the next plan.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    t.put_block(Height(0), &[None]).unwrap();
    t.flush().unwrap();
    drop(t);
    set_file_hwm(
        &SpTweaksTable::seg_dirs(&dir).body_path(0),
        u64::from(u32::MAX - 4),
    );
    let t = SpTweaksTable::open(&dir).unwrap();
    let staged = t
        .stage_blocks(&[
            (Height(1), fat.as_slice()),
            (Height(2), &[None] as &[Option<[u8; 33]>]),
        ])
        .unwrap();
    drop(staged);
    t.put_blocks(&[
        (Height(1), fat.as_slice()),
        (Height(2), &[None] as &[Option<[u8; 33]>]),
    ])
    .unwrap();
    assert_eq!(t.get_block(Height(1), 20).unwrap().unwrap(), fat);
    assert_eq!(t.get_block(Height(2), 1).unwrap().unwrap(), vec![None]);
}

/// Cross-segment `get_eligible_range` and truncates at segment-1 first slot vs
/// segment-0 last slot.
#[test]
fn rolled_segment_range_and_boundary_truncates() {
    let dir = tmp_dir();
    let t = reopen_with_next_start(&dir, u64::from(u32::MAX) + 1);
    t.put_block(Height(1), &[None]).unwrap();
    t.put_block(Height(2), &[None, None]).unwrap();
    assert_eq!(
        t.get_eligible_range(Height(0), &[1, 1, 2])
            .unwrap()
            .expect("indexed")
            .len(),
        3
    );
    t.truncate_above(Height(1)).unwrap();
    assert_eq!(t.next_height(), Height(2));
    assert!(t.get_block(Height(2), 2).unwrap().is_none());
    assert_eq!(t.get_block(Height(1), 1).unwrap(), Some(vec![None]));
    assert_eq!(t.get_block(Height(0), 1).unwrap(), Some(vec![None]));

    // Fresh table with only Height(1) on segment 1: keeping through the last slot
    // of segment 0 drops segment 1 without reading past segment 0.
    let dir = tmp_dir();
    let t = reopen_with_next_start(&dir, u64::from(u32::MAX) + 1);
    t.put_block(Height(1), &[None]).unwrap();
    t.truncate_above(Height(0)).unwrap();
    assert_eq!(t.next_height(), Height(1));
    assert!(t.get_block(Height(1), 1).unwrap().is_none());
    assert_eq!(t.get_block(Height(0), 1).unwrap(), Some(vec![None]));
    drop(t);

    // A cut that fails in segment 0 has already dropped segment 1. Its rows
    // would otherwise open as the heights below them.
    #[cfg(debug_assertions)]
    {
        let dir = tmp_dir();
        let t = reopen_with_next_start(&dir, u64::from(u32::MAX) + 1);
        t.put_block(Height(1), &[None, None]).unwrap();
        let first = t.lock().segs[0].idx.io_handle();
        rbitcoin_store::io_handle::arm_fail_flush(first, 1);
        assert!(t.truncate_through_tip(None).is_err());
        drop(t);
        let t = SpTweaksTable::open(&dir).unwrap();
        assert_eq!(t.next_height(), Height(0));
    }

    // A pair that cannot be unlinked is an error, and holds no row.
    let dir = tmp_dir();
    let t = reopen_with_next_start(&dir, u64::from(u32::MAX) + 1);
    t.put_block(Height(1), &[None]).unwrap();
    let (name, aside) = (SpTweaksTable::seg_dirs(&dir).idx_path(1), dir.join("aside"));
    fs::rename(&name, &aside).unwrap();
    fs::create_dir(&name).unwrap();
    assert!(t.truncate_above(Height(0)).is_err());
    fs::remove_dir(&name).unwrap();
    // Half a pair is on disk, so nothing is written or cut until a reopen.
    for _ in 0..2 {
        assert!(t.put_block(Height(1), &[None]).is_err());
        assert!(t.truncate_above(Height(0)).is_err());
    }
    drop(t);
    fs::rename(&aside, &name).unwrap();
    let t = SpTweaksTable::open(&dir).unwrap();
    assert_eq!(t.next_height(), Height(1));
    t.put_block(Height(1), &[None]).unwrap();
    assert_eq!(t.get_block(Height(1), 1).unwrap(), Some(vec![None]));
}

/// Two writers offer the same height. One of them gets it.
#[test]
fn racing_puts_take_a_height_once() {
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    for h in 0..64u32 {
        let start = std::sync::Barrier::new(2);
        let put = || {
            start.wait();
            t.put_block(Height(h), &[None]).is_ok()
        };
        let won = std::thread::scope(|s| {
            let other = s.spawn(put);
            [put(), other.join().unwrap()]
        });
        assert!(won[0] != won[1], "height {h}: {won:?}");
        assert_eq!(t.next_height(), Height(h + 1));
    }
}

/// `get_eligible_range`, hole handling, reorg/truncate/reopen (zero and
/// nonzero origin), and height/n_tx validation errors.
#[test]
fn eligible_range_holes_and_truncate_reopen() {
    let (a, b) = (sample_tweak(0x02, 0), sample_tweak(0x03, 0));

    // 1. Eligible range matches singles, handles empty and hole prefixes.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    assert!(matches!(
        t.put_block(Height(2), &[None]),
        Err(StoreError::Corrupt(_))
    ));
    t.put_block(Height(0), &[None, Some(a)]).unwrap();
    t.put_block(Height(1), &[None]).unwrap();
    t.put_block(Height(2), &[Some(b), None]).unwrap();
    let got = t
        .get_eligible_range(Height(0), &[2, 1, 2])
        .unwrap()
        .unwrap();
    assert_eq!(
        got,
        vec![
            t.get_eligible(Height(0), 2).unwrap().unwrap(),
            t.get_eligible(Height(1), 1).unwrap().unwrap(),
            t.get_eligible(Height(2), 2).unwrap().unwrap(),
        ]
    );
    assert!(t.get_eligible_range(Height(3), &[1]).unwrap().is_none());
    assert!(t
        .get_eligible_range(Height(0), &[])
        .unwrap()
        .unwrap()
        .is_empty());
    let prefix = t.get_eligible_range(Height(2), &[2, 1]).unwrap().unwrap();
    assert_eq!(prefix, vec![vec![(0, b)]]);

    // 2. Truncate above tip, verify kept prefix immediately, regenerate, and persist across reopen.
    t.truncate_above(Height(0)).unwrap();
    assert_eq!(t.next_height(), Height(1));
    assert!(t.get_block(Height(1), 1).unwrap().is_none());
    assert_eq!(
        t.get_block(Height(0), 2).unwrap().unwrap(),
        vec![None, Some(a)]
    );
    t.put_block(Height(1), &[Some(b)]).unwrap();
    assert_eq!(t.get_block(Height(1), 1).unwrap().unwrap(), vec![Some(b)]);
    assert_eq!(t.get_eligible(Height(1), 1).unwrap().unwrap(), vec![(0, b)]);
    t.truncate_above(Height(0)).unwrap();
    t.flush().unwrap();
    drop(t);
    let t = SpTweaksTable::open(&dir).unwrap();
    assert_eq!((t.origin_height(), t.next_height()), (Height(0), Height(1)));
    assert_eq!(
        t.get_block(Height(0), 2).unwrap().unwrap(),
        vec![None, Some(a)]
    );

    // 3. Nonzero origin: hole vs empty, put below origin, n_tx mismatch,
    // truncate_above(origin), truncate_through_tip(None), and truncate past tip.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(11)).unwrap();
    assert!(matches!(
        t.put_block(Height(10), &[None]),
        Err(StoreError::Corrupt(_))
    ));
    t.put_block(Height(11), &[None, None]).unwrap();
    t.put_block(Height(12), &[None]).unwrap();
    assert_eq!(t.get_block(Height(11), 2).unwrap(), Some(vec![None, None]));
    assert!(t.get_block(Height(13), 1).unwrap().is_none());
    assert!(t.get_block(Height(10), 1).unwrap().is_none());
    assert!(matches!(
        t.get_block(Height(11), 3),
        Err(StoreError::Corrupt(_))
    ));
    t.truncate_above(Height(11)).unwrap();
    assert_eq!(t.next_height(), Height(12));
    assert!(t.get_block(Height(12), 1).unwrap().is_none());
    assert_eq!(t.get_block(Height(11), 2).unwrap(), Some(vec![None, None]));
    t.truncate_through_tip(None).unwrap();
    assert_eq!(t.slot_count(), 0);
    t.truncate_above(Height(99)).unwrap();
}

/// Meta validation (short meta, foreign idx format, origin mismatch), missing/
/// incomplete/failed-create recovery, and legacy single-file detection/removal.
#[test]
fn open_meta_format_origin_and_legacy_file_handling() {
    // 1. Open reads origin and refuses a short meta on a clean table, and refuses foreign idx format.
    let dir = tmp_dir();
    drop(SpTweaksTable::create(&dir, Height(11)).unwrap());
    assert_eq!(
        SpTweaksTable::open(&dir).unwrap().origin_height(),
        Height(11)
    );
    set_file_hwm(
        &SpTweaksTable::meta_path(dir.path()),
        FILE_HEADER_LEN as u64 + 4,
    );
    assert!(matches!(
        SpTweaksTable::open(&dir),
        Err(StoreError::Corrupt(m)) if m.contains("meta short")
    ));

    let dir = tmp_dir();
    drop(SpTweaksTable::create(&dir, Height(11)).unwrap());
    let meta = SpTweaksTable::meta_path(dir.path());
    let mut raw = fs::read(&meta).unwrap();
    raw[FILE_HEADER_LEN + 4..FILE_HEADER_LEN + 8].copy_from_slice(&9u32.to_le_bytes());
    fs::write(&meta, &raw).unwrap();
    assert!(matches!(
        SpTweaksTable::open(&dir),
        Err(StoreError::Corrupt(m)) if m.contains("idx format")
    ));

    // 2. Missing files open_or_create cleanly; legacy_files_present checks either file.
    let dir = tmp_dir();
    let t = SpTweaksTable::open_or_create(&dir, Height(5)).unwrap();
    assert_eq!((t.origin_height(), t.slot_count()), (Height(5), 0));

    let dir = tmp_dir();
    fs::write(SpTweaksTable::idx_dir(&dir), b"old-idx").unwrap();
    assert!(SpTweaksTable::legacy_files_present(&dir));
    fs::remove_file(SpTweaksTable::idx_dir(&dir)).unwrap();
    fs::write(SpTweaksTable::body_dir(&dir), b"old-body").unwrap();
    assert!(SpTweaksTable::legacy_files_present(&dir));
    fs::write(SpTweaksTable::idx_dir(&dir), b"old-idx").unwrap();
    let t = SpTweaksTable::open_or_create(&dir, Height(0)).unwrap();
    assert!(!SpTweaksTable::legacy_files_present(&dir));
    assert!(SpTweaksTable::files_present(&dir).unwrap());
    t.put_block(Height(0), &[None]).unwrap();

    // 3. Incomplete dir repaired and origin mismatch rejected.
    let dir = tmp_dir();
    fs::create_dir_all(SpTweaksTable::idx_dir(&dir)).unwrap();
    fs::write(SpTweaksTable::idx_dir(&dir).join("partial"), b"x").unwrap();
    let t = SpTweaksTable::open_or_create(&dir, Height(3)).unwrap();
    assert_eq!(t.origin_height(), Height(3));
    drop(t);
    assert!(matches!(
        SpTweaksTable::open_or_create(&dir, Height(9)),
        Err(StoreError::Corrupt(m)) if m.contains("origin")
    ));

    // 4. Failed first create leaves no meta so open_or_create retries cleanly.
    let dir = tmp_dir();
    fs::create_dir_all(SpTweaksTable::seg_dirs(&dir).body_path(0)).unwrap();
    assert!(SpTweaksTable::create(&dir, Height(5)).is_err());
    assert!(!SpTweaksTable::files_present(&dir).unwrap());
    let t = SpTweaksTable::open_or_create(&dir, Height(5)).unwrap();
    t.put_block(Height(5), &[None]).unwrap();
    drop(t);
    assert_eq!(
        SpTweaksTable::open_or_create(&dir, Height(5))
            .unwrap()
            .next_height(),
        Height(6)
    );
}

/// Short-record trims (10-byte cut and 1-byte-short tweak) and corrupt body
/// record decoding (bad len byte and truncated tweak payload).
#[test]
fn corrupt_body_decode_and_short_record_trims() {
    let tw = sample_tweak(0x02, 0);

    // 1. Short second record drops and leaves first clean.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    t.put_block(Height(0), &[None]).unwrap();
    t.put_block(Height(1), &[Some(tw), None]).unwrap();
    drop(t);
    set_file_hwm(
        &SpTweaksTable::seg_dirs(&dir).body_path(0),
        FILE_HEADER_LEN as u64 + 1 + 10,
    );
    let t = SpTweaksTable::open(&dir).unwrap();
    assert_eq!(t.trim_last_record(2).unwrap(), TrimLast::Dropped);
    assert_eq!(t.next_height(), Height(1));
    assert_eq!(t.trim_last_record(1).unwrap(), TrimLast::Clean);
    assert_eq!(t.get_block(Height(0), 1).unwrap().unwrap(), vec![None]);

    // 2. Single tweak one byte short of 34 is dropped.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    t.put_block(Height(0), &[Some(tw)]).unwrap();
    drop(t);
    set_file_hwm(
        &SpTweaksTable::seg_dirs(&dir).body_path(0),
        FILE_HEADER_LEN as u64 + 33,
    );
    let t = SpTweaksTable::open(&dir).unwrap();
    assert_eq!(t.trim_last_record(1).unwrap(), TrimLast::Dropped);
    assert_eq!(t.next_height(), Height(0));
    assert!(t.get_block(Height(0), 1).unwrap().is_none());

    // 3. Invalid record length byte (32) fails decode with "bad len".
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    t.put_block(Height(0), &[None]).unwrap();
    t.flush().unwrap();
    drop(t);
    let body = SpTweaksTable::seg_dirs(&dir).body_path(0);
    let mut raw = fs::read(&body).unwrap();
    raw[FILE_HEADER_LEN] = 32;
    fs::write(&body, &raw).unwrap();
    assert!(matches!(
        SpTweaksTable::open(&dir).unwrap().get_block(Height(0), 1),
        Err(StoreError::Corrupt(m)) if m.contains("bad len")
    ));

    // 4. Truncated tweak payload fails decode as Corrupt.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    t.put_block(Height(0), &[Some(tw)]).unwrap();
    t.flush().unwrap();
    drop(t);
    let body = SpTweaksTable::seg_dirs(&dir).body_path(0);
    let mut raw = fs::read(&body).unwrap();
    raw.truncate(FILE_HEADER_LEN + 1 + 8);
    fs::write(&body, &raw).unwrap();
    assert!(matches!(
        SpTweaksTable::open(&dir).unwrap().get_block(Height(0), 1),
        Err(StoreError::Corrupt(_))
    ));
}

/// Failed put/truncate poisons cuts and puts until reopen, keeps the failed
/// height out of reads, and keeps the published body length durable on disk.
#[test]
#[cfg(debug_assertions)]
fn failed_put_and_truncate_poison_and_keep_old_tip_readable() {
    let tweak = sample_tweak(0x02, 0);

    // 1. Failed idx sync keeps old prefix readable and blocks truncate/trim.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    t.put_block(Height(0), &[Some(tweak)]).unwrap();
    {
        let inner = t.inner.lock().unwrap();
        rbitcoin_store::io_handle::arm_fail_sync(inner.segs.last().unwrap().idx.io_handle(), 1);
    }
    assert!(t.put_block(Height(1), &[Some(tweak)]).is_err());
    assert_eq!(t.next_height(), Height(1));
    assert!(t.get_block(Height(1), 1).unwrap().is_none());
    assert_eq!(t.get_block(Height(0), 1).unwrap(), Some(vec![Some(tweak)]));
    assert!(matches!(
        t.truncate_keep_slots(0),
        Err(StoreError::Rejected(_))
    ));
    assert!(matches!(
        t.trim_last_record(1),
        Err(StoreError::Rejected(_))
    ));
    assert_eq!(t.get_block(Height(0), 1).unwrap(), Some(vec![Some(tweak)]));

    // 2. Failed idx flush after body length keeps old tip readable and header > old_len.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    t.put_block(Height(0), &[Some(tweak)]).unwrap();
    let old_len = t.body_logical_len();
    {
        let inner = t.inner.lock().unwrap();
        rbitcoin_store::io_handle::arm_fail_flush(inner.segs.last().unwrap().idx.io_handle(), 1);
    }
    assert!(t.put_block(Height(1), &[Some(tweak)]).is_err());
    assert_eq!(t.next_height(), Height(1));
    assert_eq!(t.get_block(Height(0), 1).unwrap(), Some(vec![Some(tweak)]));
    t.flush().unwrap();
    let raw = fs::read(SpTweaksTable::body_dir(&dir).join("000000")).unwrap();
    assert!(u64::from_le_bytes(raw[8..16].try_into().unwrap()) > old_len);

    // 3. Failed truncate to empty poisons the next put.
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    put_heights(&t, 2);
    {
        let inner = t.inner.lock().unwrap();
        rbitcoin_store::io_handle::arm_fail_flush(inner.segs[0].body.io_handle(), 1);
    }
    assert!(t.truncate_through_tip(None).is_err());
    assert!(matches!(
        t.put_block(t.next_height(), &[None]),
        Err(StoreError::Rejected(_))
    ));
}

/// A crash can leave the body length durable and the idx length old. The
/// last-record fit cuts the body back, and the next put lands after it.
#[test]
fn the_fit_cuts_a_body_length_published_before_its_idx() {
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    let mut tweak = [0u8; 33];
    tweak[0] = 0x02;
    t.put_block(Height(0), &[Some(tweak)]).unwrap();
    let idx_path = t
        .inner
        .lock()
        .unwrap()
        .segs
        .last()
        .unwrap()
        .idx
        .path()
        .to_path_buf();
    let mut old_header = [0u8; FILE_HEADER_LEN];
    fs::File::open(&idx_path)
        .unwrap()
        .read_exact(&mut old_header)
        .unwrap();
    t.put_block(Height(1), &[Some(tweak)]).unwrap();
    drop(t);
    // The crash came after the body length and before the idx length.
    let mut idx = fs::OpenOptions::new().write(true).open(&idx_path).unwrap();
    idx.write_all(&old_header).unwrap();
    drop(idx);
    let t = SpTweaksTable::open(&dir).unwrap();
    assert_eq!(t.next_height(), Height(1));
    // Query open fits the last record to its block's `n_tx` before any use.
    assert_eq!(t.trim_last_record(1).unwrap(), TrimLast::Cut);
    assert_eq!(t.get_block(Height(0), 1).unwrap(), Some(vec![Some(tweak)]));
    let mut other = tweak;
    other[1] = 0x77;
    t.put_block(Height(1), &[Some(other)]).unwrap();
    drop(t);
    let t = SpTweaksTable::open(&dir).unwrap();
    assert_eq!(t.get_block(Height(1), 1).unwrap(), Some(vec![Some(other)]));
    assert_eq!(t.get_block(Height(0), 1).unwrap(), Some(vec![Some(tweak)]));
}

/// A body an older truncate grew far past the last record is cut back to
/// the record without reading the whole tail: the trim reads at most one
/// record's cap.
#[test]
#[cfg(debug_assertions)]
fn trim_of_a_grown_body_reads_at_most_one_record() {
    let dir = tmp_dir();
    put_heights(&SpTweaksTable::create(&dir, Height(0)).unwrap(), 2);
    let body = SpTweaksTable::seg_dirs(&dir).body_path(0);
    let t = SpTweaksTable::open(&dir).unwrap();
    let end = t.body_logical_len();
    drop(t);
    let grown = 64u64 << 20;
    set_file_hwm(&body, grown);
    let t = SpTweaksTable::open(&dir).unwrap();
    // One block of two outputs: a 33-byte tweak and an empty slot.
    let off = end - 35;
    rbitcoin_store::io_handle::arm_fail_pread_len((grown - off) as usize, 1);
    let trimmed = t.trim_last_record(2);
    rbitcoin_store::io_handle::disarm_thread();
    assert_eq!(trimmed.unwrap(), TrimLast::Cut);
    assert_eq!(t.body_logical_len(), end);
    assert!(t.get_block(Height(1), 2).unwrap().is_some());
}

/// A new table's `meta` and its two directories are durable before the
/// first put can return. A put syncs only the segment files and their own
/// directories.
#[cfg(all(unix, debug_assertions))]
#[test]
fn create_syncs_the_new_table_directories() {
    let dir = tmp_dir();
    rbitcoin_store::file::arm_fsync_dir_trace();
    let _t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    let synced = rbitcoin_store::file::take_fsynced_dirs();
    for want in [
        dir.to_path_buf(),
        SpTweaksTable::idx_dir(&dir),
        SpTweaksTable::body_dir(&dir),
    ] {
        assert!(
            synced.contains(&want),
            "{} was not synced, got {synced:?}",
            want.display()
        );
    }
}

/// A path open cannot stat is not a missing path. With `meta` or the body
/// unreadable, open refuses and unlinks nothing: not the index, not a
/// leftover single-file body. With both back the index opens whole.
#[cfg(unix)]
#[test]
fn open_or_create_keeps_an_index_whose_meta_cannot_be_stat() {
    let dir = tmp_dir();
    let mut tweak = [0u8; 33];
    tweak[0] = 0x02;
    tweak[32] = 0xab;
    let t = SpTweaksTable::open_or_create(&dir, Height(5)).unwrap();
    t.put_block(Height(5), &[Some(tweak)]).unwrap();
    drop(t);
    let refused = |want: &Path| match SpTweaksTable::open_or_create(&dir, Height(5)) {
        Err(StoreError::Io { path, .. }) => assert_eq!(path, want),
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("open_or_create replaced an index it could not stat"),
    };
    // A link to itself: every stat of it fails with ELOOP.
    let self_link = |p: &Path| std::os::unix::fs::symlink(p, p).unwrap();
    let meta = SpTweaksTable::meta_path(&dir);
    let meta_aside = dir.join("meta.aside");
    fs::rename(&meta, &meta_aside).unwrap();
    self_link(&meta);
    refused(&meta);

    let body = SpTweaksTable::body_dir(&dir);
    let body_aside = dir.join("body.aside");
    fs::rename(&body, &body_aside).unwrap();
    refused(&meta);
    fs::write(&body, b"leftover").unwrap();
    refused(&meta);
    assert!(body.is_file(), "a refused open dropped the leftover body");
    fs::remove_file(&body).unwrap();

    fs::remove_file(&meta).unwrap();
    self_link(&body);
    refused(&body);
    assert!(SpTweaksTable::seg_dirs(&dir).idx_path(0).is_file());
    fs::remove_file(&body).unwrap();

    fs::rename(&body_aside, &body).unwrap();
    fs::rename(&meta_aside, &meta).unwrap();
    let t = SpTweaksTable::open_or_create(&dir, Height(5)).unwrap();
    assert_eq!(t.next_height(), Height(6));
    assert_eq!(t.get_block(Height(5), 1).unwrap(), Some(vec![Some(tweak)]));
}

const PAST_BODY: u32 = 16 << 20;

fn put_heights(t: &SpTweaksTable, n: u32) {
    let mut tweak = [0u8; 33];
    tweak[0] = 0x02;
    for h in 0..n {
        tweak[32] = h as u8;
        t.put_block(Height(h), &[Some(tweak), None]).unwrap();
    }
}

/// Damage idx slot `ix`'s offset, as bit rot would.
fn poke_off(dir: &Path, ix: u64, v: u32) {
    let idx = SpTweaksTable::seg_dirs(dir).idx_path(0);
    let mut f = fs::OpenOptions::new().write(true).open(idx).unwrap();
    f.seek(SeekFrom::Start(FILE_HEADER_LEN as u64 + ix * 4))
        .unwrap();
    f.write_all(&v.to_le_bytes()).unwrap();
}

fn body_file_len(dir: &Path) -> u64 {
    fs::metadata(SpTweaksTable::seg_dirs(dir).body_path(0))
        .unwrap()
        .len()
}

/// Damaged slot offsets and oversized records neither grow the body nor cut
/// earlier records, and fail range reads as `Corrupt` before allocating (issue 2364).
#[test]
fn damaged_offsets_and_oversized_records_safe_truncate_trim_and_reads() {
    // 1. Cut offset past body or below kept start keeps earlier records without growing body.
    for poke_val in [PAST_BODY, FILE_HEADER_LEN as u32] {
        let dir = tmp_dir();
        put_heights(&SpTweaksTable::create(&dir, Height(0)).unwrap(), 4);
        poke_off(&dir, 2, poke_val);
        let t = SpTweaksTable::open(&dir).unwrap();
        t.truncate_above(Height(1)).unwrap();
        assert!(t.body_logical_len() < u64::from(PAST_BODY));
        assert!(body_file_len(&dir) < u64::from(PAST_BODY));
        assert!(t.get_block(Height(0), 2).unwrap().is_some());
        assert!(matches!(
            t.get_block(Height(1), 2),
            Err(StoreError::Corrupt(_))
        ));
        assert!(t.get_block(Height(2), 2).unwrap().is_none());
    }

    // 2. Last offset below previous record drops unread, then next fit cuts previous record.
    let dir = tmp_dir();
    put_heights(&SpTweaksTable::create(&dir, Height(0)).unwrap(), 3);
    let len = SpTweaksTable::open(&dir).unwrap().body_logical_len();
    poke_off(&dir, 2, FILE_HEADER_LEN as u32);
    let t = SpTweaksTable::open(&dir).unwrap();
    assert_eq!(t.trim_last_record(2).unwrap(), TrimLast::Dropped);
    assert_eq!(t.body_logical_len(), len);
    assert_eq!(t.trim_last_record(2).unwrap(), TrimLast::Cut);
    assert!(t.get_block(Height(1), 2).unwrap().is_some());
    assert!(t.get_block(Height(0), 2).unwrap().is_some());

    // 3. Last offset past body drops without growing body.
    let dir = tmp_dir();
    put_heights(&SpTweaksTable::create(&dir, Height(0)).unwrap(), 2);
    poke_off(&dir, 1, PAST_BODY);
    let t = SpTweaksTable::open(&dir).unwrap();
    assert_eq!(t.trim_last_record(2).unwrap(), TrimLast::Dropped);
    assert!(t.body_logical_len() < u64::from(PAST_BODY));
    assert!(body_file_len(&dir) < u64::from(PAST_BODY));

    // 4. Range read past body or over the 32 MiB size cap is Corrupt.
    let dir = tmp_dir();
    put_heights(&SpTweaksTable::create(&dir, Height(0)).unwrap(), 4);
    poke_off(&dir, 2, PAST_BODY);
    assert!(matches!(
        SpTweaksTable::open(&dir)
            .unwrap()
            .read_height_bytes_range(Height(1), 1),
        Err(StoreError::Corrupt("sp_tweaks off past body"))
    ));

    let dir = tmp_dir();
    put_heights(&SpTweaksTable::create(&dir, Height(0)).unwrap(), 4);
    set_file_hwm(&SpTweaksTable::seg_dirs(&dir).body_path(0), 64 << 20);
    assert!(matches!(
        SpTweaksTable::open(&dir)
            .unwrap()
            .read_height_bytes_range(Height(3), 1),
        Err(StoreError::Corrupt("sp_tweaks record too long"))
    ));
}

#[test]
fn trim_prealloc_releases_body_headroom_and_tightens_future_growth() {
    let dir = tmp_dir();
    let t = SpTweaksTable::create(&dir, Height(0)).unwrap();
    put_heights(&t, 3);
    {
        let inner = t.inner.lock().unwrap();
        inner.segs[0]
            .body
            .ensure_capacity_grow(8 * 1024 * 1024)
            .unwrap();
    }
    assert_eq!(body_file_len(&dir), 8 * 1024 * 1024);

    let released = t.trim_prealloc(true).unwrap();
    let trimmed_len = body_file_len(&dir);
    assert!(released > 7 * 1024 * 1024, "released={released}");
    assert_eq!(trimmed_len % 4096, 0);
    assert!(trimmed_len <= 4096);

    // Growth after tightening uses Tight1MiB (+1 MiB), not Slab doubling.
    let four = 4 * 1024 * 1024u64;
    {
        let inner = t.inner.lock().unwrap();
        inner.segs[0].body.ensure_capacity_grow(four).unwrap();
    }
    assert_eq!(body_file_len(&dir), four + (1 << 20));
    // A newly rolled segment created after tightening also starts tight.
    {
        let mut inner = t.inner.lock().unwrap();
        t.dirs.roll(&mut inner.segs).unwrap();
        inner.segs[1].body.ensure_capacity_grow(four).unwrap();
    }
    assert_eq!(
        std::fs::metadata(t.dirs.body_path(1)).unwrap().len(),
        four + (1 << 20)
    );
    t.trim_prealloc(true).unwrap();
    drop(t);

    let reopened = SpTweaksTable::open(&dir).unwrap();
    for h in 0..3 {
        assert!(reopened.get_block(Height(h), 2).unwrap().is_some());
    }
}
