use rbitcoin_primitives::{Fk, TableKind};
use rbitcoin_store::delta_loc::*;
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::{leading_header_bytes, FILE_HEADER_LEN};
use rbitcoin_store::testutil::TempDir;

#[test]
fn window_and_within() {
    assert_eq!(loc_window(1), 0);
    assert_eq!(loc_within(1), 0);
    assert_eq!(loc_window(1024), 0);
    assert_eq!(loc_within(1024), 1023);
    assert_eq!(loc_window(1025), 1);
    assert_eq!(loc_within(1025), 0);
}

#[test]
fn pack_create_n_out_zero_is_corrupt() {
    match pack_create_pair(1, 0) {
        Err(StoreError::Corrupt(m)) => assert!(m.contains("create n_out"), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn pack_create_sentinels() {
    let (s, n, ovf) = pack_create_pair(1, 1).unwrap();
    assert_eq!((s, n, ovf), (1, 1, None));
    let (s, n, ovf) = pack_create_pair(255, 255).unwrap();
    assert_eq!((s, n, ovf), (255, 255, None));
    let (s, n, ovf) = pack_create_pair(256, 1).unwrap();
    assert_eq!((s, n), (0, 1));
    assert_eq!(ovf, Some((256, 1)));
    let (s, n, ovf) = pack_create_pair(1, 256).unwrap();
    assert_eq!((s, n), (1, 0));
    assert_eq!(ovf, Some((1, 256)));
}

#[test]
fn pack_create_pair_past_u16_is_ok() {
    let (s, n, ovf) = pack_create_pair(65536, 1).expect("strides 65536");
    assert_eq!((s, n), (0, 1));
    let (st, no) = ovf.expect("ovf");
    assert_eq!(st, 65536);
    assert_eq!(no, 1);
    let (s, n, ovf) = pack_create_pair(1, 65536).expect("n_out 65536");
    assert_eq!((s, n), (1, 0));
    let (st, no) = ovf.expect("ovf");
    assert_eq!(st, 1);
    assert_eq!(no, 65536);
    let (s, n, ovf) = pack_create_pair(65536, 65536).expect("both");
    assert_eq!((s, n), (0, 0));
    let (st, no) = ovf.expect("ovf");
    assert_eq!(st, 65536);
    assert_eq!(no, 65536);
    let (s, n, ovf) = pack_create_pair(65535, 65535).unwrap();
    assert_eq!((s, n), (0, 0));
    let (st, no) = ovf.expect("ovf");
    assert_eq!(st, 65535);
    assert_eq!(no, 65535);
}

/// Seqsigwit checkpoint is 8 bytes. A disk-full write there must drop the
/// overflow row so the same batch can be appended again and reopened.
#[test]
fn delta_loc_checkpoint_enospc_drops_the_ovf_row() {
    let dir = TempDir::labeled("delta-ovf-rewind").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let fat = 65536 * IDX_STRIDE;
    let mut starts = Vec::with_capacity(1024);
    let mut lens = Vec::with_capacity(1024);
    let mut cursor = FILE_HEADER_LEN as u64;
    for i in 0..1024 {
        let len = if i == 1023 { fat } else { 8 };
        starts.push(cursor);
        lens.push(len);
        cursor += len;
    }
    let off = loc.off.io_handle();
    rbitcoin_store::io_handle::arm_fail_hwm_pwrites(off, 1);
    let _disarm = rbitcoin_store::io_handle::FaultGuard::handle(off);
    let err = loc
        .append(&starts, &lens)
        .expect_err("seqsigwit.off disk full");
    assert!(matches!(err, StoreError::Io { .. }), "{err}");
    drop(_disarm);
    assert!(
        loc.ovf_rows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty(),
        "ovf row survived the failed checkpoint"
    );
    assert_eq!(loc.count(), 0);
    loc.append(&starts, &lens)
        .expect("retry once the checkpoint write works");
    assert_eq!(loc.count(), 1024);
    let path = dir.path().to_path_buf();
    drop(loc);
    let loc = DeltaLoc::open(&path, "seqsigwit").unwrap();
    assert_eq!(
        loc.range_batch(&[Fk(1024)]).unwrap()[0],
        Some((FILE_HEADER_LEN as u64 + 1023 * 8, fat))
    );
}

/// The loc header names 1023 creates. The checkpoint and the overflow
/// file still name the longer suffix. Open keeps the prefix.
#[test]
fn delta_loc_truncate_across_window_reopens_at_the_short_prefix() {
    let dir = TempDir::labeled("delta-window-crash").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let mut starts = Vec::with_capacity(1025);
    let mut lens = Vec::with_capacity(1025);
    let mut cursor = FILE_HEADER_LEN as u64;
    for i in 0..1025 {
        let len = if i == 1023 || i == 1024 {
            65536 * IDX_STRIDE
        } else {
            8
        };
        starts.push(cursor);
        lens.push(len);
        cursor = cursor.saturating_add(len);
    }
    loc.append(&starts, &lens).unwrap();
    let path = dir.path().to_path_buf();
    drop(loc);
    let short = FILE_HEADER_LEN as u64 + 1023 * 2;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(path.join("seqsigwit.loc"))
        .unwrap();
    use std::io::{Seek, SeekFrom, Write};
    f.seek(SeekFrom::Start(8)).unwrap();
    f.write_all(&short.to_le_bytes()).unwrap();
    drop(f);
    let loc = DeltaLoc::open(&path, "seqsigwit").expect("short prefix opens");
    assert_eq!(loc.count(), 1023);
    let rows = loc
        .ovf_rows
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert!(
        rows.iter().all(|row| row.0 <= loc.count()),
        "overflow row past the prefix: {rows:?}"
    );
}

/// The loc header names 7 creates inside one window. Overflow rows at 9 and
/// 10 are still in the file. Open drops them, and the next overflow create
/// appends.
#[test]
fn delta_loc_short_prefix_inside_a_window_drops_later_ovf_rows() {
    let dir = TempDir::labeled("delta-ovf-inside-window").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let fat = 65536 * IDX_STRIDE;
    let mut starts = Vec::with_capacity(10);
    let mut lens = Vec::with_capacity(10);
    let mut cursor = FILE_HEADER_LEN as u64;
    for i in 0..10 {
        let len = if i == 8 || i == 9 { fat } else { 8 };
        starts.push(cursor);
        lens.push(len);
        cursor = cursor.saturating_add(len);
    }
    let _ = cursor;
    loc.append(&starts, &lens).unwrap();
    let path = dir.path().to_path_buf();
    drop(loc);
    let short = FILE_HEADER_LEN as u64 + 7 * 2;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(path.join("seqsigwit.loc"))
        .unwrap();
    use std::io::{Seek, SeekFrom, Write};
    f.seek(SeekFrom::Start(8)).unwrap();
    f.write_all(&short.to_le_bytes()).unwrap();
    drop(f);
    let loc = DeltaLoc::open(&path, "seqsigwit").expect("short prefix opens");
    assert_eq!(loc.count(), 7);
    let rows = loc
        .ovf_rows
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert!(
        rows.iter().all(|row| row.0 <= 7),
        "overflow row past the prefix: {rows:?}"
    );
    let next = FILE_HEADER_LEN as u64 + 7 * 8;
    loc.append(&[next], &[fat])
        .expect("next overflow create appends");
    assert_eq!(loc.count(), 8);
    assert_eq!(loc.range_batch(&[Fk(8)]).unwrap()[0], Some((next, fat)));
    let rows = loc
        .ovf_rows
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert_eq!(rows.len(), 1, "later overflow rows stayed: {rows:?}");
    assert_eq!(rows[0].0, 8);
}

/// The overflow row sits past its header. No bytes there is no row, and
/// open keeps the locator count. A failed read of the locator slot stops
/// open and leaves that count on disk. A later open cuts the create.
#[test]
fn delta_loc_unreadable_slot_for_a_row_past_the_header_does_not_open() {
    let dir = TempDir::labeled("delta-loc-slot-read").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let fat = 65536 * IDX_STRIDE;
    loc.append(
        &[FILE_HEADER_LEN as u64, FILE_HEADER_LEN as u64 + 8],
        &[8, fat],
    )
    .unwrap();
    let path = dir.path().to_path_buf();
    drop(loc);
    let ovf = path.join("seqsigwit.loc.ovf");
    let saved = std::fs::read(&ovf).unwrap();
    assert!(saved.len() as u64 > FILE_HEADER_LEN as u64 + 12);

    let mut f = std::fs::OpenOptions::new().write(true).open(&ovf).unwrap();
    use std::io::{Seek, SeekFrom, Write};
    f.seek(SeekFrom::Start(8)).unwrap();
    f.write_all(&(FILE_HEADER_LEN as u64).to_le_bytes())
        .unwrap();
    f.set_len(FILE_HEADER_LEN as u64).unwrap();
    drop(f);
    let loc = DeltaLoc::open(&path, "seqsigwit").expect("a short overflow read is no row");
    assert_eq!(loc.count(), 2);
    drop(loc);

    std::fs::write(&ovf, &saved).unwrap();
    let mut f = std::fs::OpenOptions::new().write(true).open(&ovf).unwrap();
    f.seek(SeekFrom::Start(8)).unwrap();
    f.write_all(&(FILE_HEADER_LEN as u64).to_le_bytes())
        .unwrap();
    drop(f);
    rbitcoin_store::io_handle::arm_fail_pread_len(2, 1);
    let disarm = rbitcoin_store::io_handle::FaultGuard::thread();
    match DeltaLoc::open(&path, "seqsigwit") {
        Err(StoreError::Io { .. }) => {}
        Ok(_) => panic!("an unreadable locator slot opened"),
        Err(other) => panic!("{other}"),
    }
    drop(disarm);
    let logical = u64::from_le_bytes(
        std::fs::read(path.join("seqsigwit.loc")).unwrap()[8..16]
            .try_into()
            .unwrap(),
    );
    assert_eq!(logical, FILE_HEADER_LEN as u64 + 4);

    let loc = DeltaLoc::open(&path, "seqsigwit").expect("a readable slot cuts the create");
    assert_eq!(loc.count(), 1);
    let rows = loc
        .ovf_rows
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert!(rows.is_empty(), "the withheld row stayed: {rows:?}");
}

#[test]
fn delta_loc_append_and_batch_order() {
    let dir = TempDir::labeled("delta-loc").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let starts: Vec<u64> = (0..4).map(|i| FILE_HEADER_LEN as u64 + i * 16).collect();
    loc.append(&starts, &[16, 16, 16, 16]).unwrap();
    assert_eq!(loc.count(), 4);
    let fks = [Fk(3), Fk(1), Fk(4), Fk::NULL, Fk(99)];
    let got = loc.range_batch(&fks).unwrap();
    assert_eq!(got[0], Some((FILE_HEADER_LEN as u64 + 32, 16)));
    assert_eq!(got[1], Some((FILE_HEADER_LEN as u64, 16)));
    assert_eq!(got[2], Some((FILE_HEADER_LEN as u64 + 48, 16)));
    assert_eq!(got[3], None);
    assert_eq!(got[4], None);
}

/// Create 1025 starts at the checkpoint open read from `seqsigwit.off`.
#[test]
fn delta_loc_open_reads_the_next_window() {
    let dir = TempDir::labeled("delta-next-window").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let mut starts = Vec::with_capacity(1025);
    let mut lens = Vec::with_capacity(1025);
    let mut cursor = FILE_HEADER_LEN as u64;
    for _ in 0..1025 {
        starts.push(cursor);
        lens.push(8);
        cursor += 8;
    }
    loc.append(&starts, &lens).unwrap();
    drop(loc);
    let loc = DeltaLoc::open(dir.path(), "seqsigwit").unwrap();
    let start = FILE_HEADER_LEN as u64 + 1024 * 8;
    assert_eq!(loc.range_batch(&[Fk(1025)]).unwrap()[0], Some((start, 8)));
    let cps = loc.checkpoints.read().unwrap_or_else(|e| e.into_inner());
    assert_eq!(cps.as_slice(), &[start]);
}

#[test]
fn delta_loc_open_reads_the_overflow_row() {
    let dir = TempDir::labeled("delta-ovf-row").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let fat = 65536 * IDX_STRIDE;
    loc.append(&[FILE_HEADER_LEN as u64], &[fat]).unwrap();
    drop(loc);
    let loc = DeltaLoc::open(dir.path(), "seqsigwit").unwrap();
    let rows = loc
        .ovf_rows
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert_eq!(rows, vec![(1, 65536)]);
    assert_eq!(
        loc.range_batch(&[Fk(1)]).unwrap()[0],
        Some((FILE_HEADER_LEN as u64, fat))
    );

    let ragged = TempDir::labeled("delta-ovf-ragged").unwrap();
    let loc = DeltaLoc::create(ragged.path(), "seqsigwit").unwrap();
    loc.ovf.set_logical_len(FILE_HEADER_LEN as u64 + 4).unwrap();
    drop(loc);
    let err = match DeltaLoc::open(ragged.path(), "seqsigwit") {
        Ok(_) => panic!("open accepted a ragged overflow file"),
        Err(err) => err,
    };
    assert!(
        matches!(err, StoreError::Corrupt(m) if m.contains("loc ovf size")),
        "{err:?}"
    );
}

#[test]
fn delta_loc_u16_overflow_and_missing() {
    let dir = TempDir::labeled("delta-ovf").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let fat = 65536 * IDX_STRIDE;
    loc.append(&[FILE_HEADER_LEN as u64], &[fat]).unwrap();
    let got = loc.range_batch(&[Fk(1)]).unwrap();
    assert_eq!(got[0], Some((FILE_HEADER_LEN as u64, fat)));
    drop(loc);
    std::fs::remove_file(dir.path().join("seqsigwit.loc.ovf")).unwrap();
    let loc = DeltaLoc::open(dir.path(), "seqsigwit").unwrap();
    match loc.range_batch(&[Fk(1)]) {
        Err(StoreError::Corrupt(m)) => assert!(m.contains("overflow missing"), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn pack_u16_seqsigwit_overflow_at_512kib() {
    let (d, ovf) = pack_u16_strides_seqsigwit(1).unwrap();
    assert_eq!((d, ovf), (1, None));
    let (d, ovf) = pack_u16_strides_seqsigwit(65535).unwrap();
    assert_eq!((d, ovf), (65535, None));
    let (d, ovf) = pack_u16_strides_seqsigwit(65536).unwrap();
    assert_eq!(d, 0);
    assert_eq!(ovf, Some(65536));
}

#[test]
fn range_batch_returns_appended_spans() {
    let dir = TempDir::labeled("delta-range-typed").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let fat = 65536 * IDX_STRIDE;
    let mut starts = Vec::new();
    let mut lens = Vec::new();
    let mut cursor = FILE_HEADER_LEN as u64;
    for len in [8u64, 16, fat] {
        starts.push(cursor);
        lens.push(len);
        cursor = cursor.saturating_add(len);
    }
    loc.append(&starts, &lens).unwrap();
    let rows = loc
        .range_batch(&[Fk(1), Fk(3), Fk(2), Fk(0), Fk(9)])
        .unwrap();
    assert_eq!(rows[0], Some((starts[0], lens[0])));
    assert_eq!(rows[1], Some((starts[2], lens[2])));
    assert_eq!(rows[2], Some((starts[1], lens[1])));
    assert_eq!(rows[3], None);
    assert_eq!(rows[4], None);
}

/// Neighborhood of `strides_from_aligned_len` empty / unaligned / u32 cap.
#[test]
fn strides_from_aligned_len_cells() {
    assert!(strides_from_aligned_len(0).is_err());
    assert!(strides_from_aligned_len(7).is_err());
    assert_eq!(strides_from_aligned_len(8).unwrap(), 1);
    assert_eq!(strides_from_aligned_len(16).unwrap(), 2);
    assert_eq!(
        strides_from_aligned_len(u64::from(u32::MAX) * IDX_STRIDE).unwrap(),
        u32::MAX
    );
    assert!(strides_from_aligned_len((u64::from(u32::MAX) + 1) * IDX_STRIDE).is_err());
}

/// Neighborhood of `DeltaLoc::append` consecutive-start check.
#[test]
fn delta_loc_stage_rejects_a_start_gap() {
    let dir = TempDir::labeled("delta-gap").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let a = FILE_HEADER_LEN as u64;
    let err = loc.append(&[a, a + 16], &[8, 8]).unwrap_err();
    assert!(matches!(err, StoreError::Corrupt(_)), "{err:?}");
}

fn header_at_schema_22(logical: u64) -> Vec<u8> {
    let mut header = leading_header_bytes(TableKind::DeltaLoc, logical).to_vec();
    header[4..6].copy_from_slice(&22u16.to_le_bytes());
    header
}

fn v22_ovf_row(fk: u64) -> [u8; 12] {
    let mut row = [0u8; 12];
    row[..8].copy_from_slice(&fk.to_le_bytes());
    row[8..10].copy_from_slice(&1u16.to_le_bytes());
    row[10..12].copy_from_slice(&1u16.to_le_bytes());
    row
}

/// A missing overflow row names the table the locator was opened for.
#[test]
fn delta_loc_pin_missing_names_the_stem() {
    let dir = TempDir::labeled("delta-missing-stem").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let fat = 65536 * IDX_STRIDE;
    loc.append(&[FILE_HEADER_LEN as u64], &[fat]).unwrap();
    loc.ovf_rows.write().unwrap().clear();
    let err = loc.range_batch(&[Fk(1)]).unwrap_err();
    assert!(
        matches!(err, StoreError::Corrupt(m) if m.contains("seqsigwit.loc")),
        "create names the seqsigwit overflow: {err:?}"
    );
    drop(loc);
    std::fs::remove_file(dir.path().join("seqsigwit.loc.ovf")).unwrap();
    let loc = DeltaLoc::open(dir.path(), "seqsigwit").unwrap();
    let err = loc.range_batch(&[Fk(1)]).unwrap_err();
    assert!(
        matches!(err, StoreError::Corrupt(m) if m.contains("seqsigwit.loc")),
        "open names the seqsigwit overflow: {err:?}"
    );
}

/// Schema 22 rows must ascend. A later smaller create id is refused.
#[test]
fn delta_loc_pin_descending_v22_rows_are_refused() {
    let dir = TempDir::labeled("delta-mig-order").unwrap();
    let path = dir.path().join("create.loc.ovf");
    let mut bytes = header_at_schema_22(FILE_HEADER_LEN as u64 + 24);
    bytes.extend_from_slice(&v22_ovf_row(2));
    bytes.extend_from_slice(&v22_ovf_row(1));
    std::fs::write(&path, &bytes).unwrap();
    let err = migrate_create_ovf_v22_if_needed(&path).unwrap_err();
    assert!(
        matches!(err, StoreError::Corrupt(m) if m.contains("ovf order")),
        "{err:?}"
    );
}

/// The overflow row pairs both bytes: a slot with zero must mean that
/// field overflowed, not that either field did.
#[test]
fn ovf_row_matches_slot_pair_truth_table() {
    let row = |strides: u32, n_out: u32| {
        let mut r = [0u8; 16];
        r[0..8].copy_from_slice(&7u64.to_le_bytes());
        r[8..12].copy_from_slice(&strides.to_le_bytes());
        r[12..16].copy_from_slice(&n_out.to_le_bytes());
        r
    };
    for (strides, n_out, slot, want) in [
        (7, 3, [7, 3], true),
        (256, 3, [0, 3], true),
        (7, 300, [7, 0], true),
        (256, 300, [0, 0], true),
        (256, 1, [0, 0], false),
        (1, 256, [0, 0], false),
        (1, 1, [0, 0], false),
        (8, 3, [7, 3], false),
        (7, 4, [7, 3], false),
        (256, 3, [7, 3], false),
    ] {
        assert_eq!(
            ovf_row_matches_slot(&row(strides, n_out), &slot, true),
            want,
            "strides={strides} n_out={n_out} slot={slot:?}"
        );
    }
    let mut single = [0u8; 16];
    single[0..8].copy_from_slice(&3u64.to_le_bytes());
    single[8..12].copy_from_slice(&65536u32.to_le_bytes());
    assert!(ovf_row_matches_slot(&single, &[0, 0], false));
    single[8..12].copy_from_slice(&65535u32.to_le_bytes());
    assert!(!ovf_row_matches_slot(&single, &[0, 0], false));
    assert!(!ovf_row_matches_slot(&row(7, 3), &[7, 3], false));
}

/// The crash window after the loc header shrinks but before off/ovf fit:
/// state 3000 -> 1024 with the old off/ovf left long. Open keeps 1024 and
/// trims the surplus instead of deriving 2047 from the checkpoint.
#[test]
fn delta_loc_truncate_loc_first_crash_window() {
    let dir = TempDir::labeled("delta-trunc-order").unwrap();
    let loc = DeltaLoc::create(dir.path(), "seqsigwit").unwrap();
    let fat = 65536 * IDX_STRIDE;
    let mut starts = Vec::with_capacity(3000);
    let mut lens = Vec::with_capacity(3000);
    let mut cursor = FILE_HEADER_LEN as u64;
    for i in 0..3000 {
        let len = if i == 1023 || i == 2046 { fat } else { 8 };
        starts.push(cursor);
        lens.push(len);
        cursor = cursor.saturating_add(len);
    }
    loc.append(&starts, &lens).unwrap();
    assert_eq!(loc.count(), 3000);
    // truncate_to_count publishes+syncs loc first; crash before fit leaves this.
    loc.loc
        .set_logical_len(FILE_HEADER_LEN as u64 + 1024 * 2)
        .unwrap();
    let path = dir.path().to_path_buf();
    drop(loc);
    let loc = DeltaLoc::open(&path, "seqsigwit").unwrap();
    assert_eq!(loc.count(), 1024, "loc header is the prefix");
    let rows = loc
        .ovf_rows
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert_eq!(rows, vec![(1024, 65536)]);
    assert_eq!(
        loc.range_batch(&[Fk(1024)]).unwrap()[0],
        Some((starts[1023], fat))
    );
    assert_eq!(loc.off.logical_len(), FILE_HEADER_LEN as u64 + 8);
    assert_eq!(loc.ovf.logical_len(), FILE_HEADER_LEN as u64 + 12);
}
