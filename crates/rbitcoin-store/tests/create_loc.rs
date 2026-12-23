use rbitcoin_primitives::Fk;
use rbitcoin_store::create_loc::*;
use rbitcoin_store::delta_loc::IDX_STRIDE;
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::FILE_HEADER_LEN;
use rbitcoin_store::io_handle::FaultGuard;
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::IoCtx;
use std::path::Path;

fn rec(txout_start: u64, txout_len: u64, spent_start: u64, n_out: u32) -> CreateLocAppend {
    CreateLocAppend {
        txout_start,
        txout_len,
        spent_start,
        n_out,
    }
}

fn chain(n_out: &[u32], txout_len: &[u64]) -> Vec<CreateLocAppend> {
    assert_eq!(n_out.len(), txout_len.len());
    let mut tx = FILE_HEADER_LEN as u64;
    let mut sp = FILE_HEADER_LEN as u64;
    let mut out = Vec::with_capacity(n_out.len());
    for (&n, &tlen) in n_out.iter().zip(txout_len.iter()) {
        out.push(rec(tx, tlen, sp, n));
        tx += tlen;
        sp += u64::from(n) * IDX_STRIDE;
    }
    out
}

fn ovf_data_len(dir: &Path) -> u64 {
    let bytes = std::fs::read(dir.join("create.loc.ovf")).unwrap();
    let logical = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    logical - FILE_HEADER_LEN as u64
}

fn write_loc_hwm(path: &Path, logical: u64) {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(8)).unwrap();
    f.write_all(&logical.to_le_bytes()).unwrap();
}

fn write_legacy_create_ovf_v22(dir: &Path, rows: &[(u64, u16, u16)]) {
    use rbitcoin_primitives::{TableKind, STORE_MAGIC};
    let mut payload = Vec::new();
    for &(fk, st, n) in rows {
        payload.extend_from_slice(&fk.to_le_bytes());
        payload.extend_from_slice(&st.to_le_bytes());
        payload.extend_from_slice(&n.to_le_bytes());
    }
    let logical = FILE_HEADER_LEN as u64 + payload.len() as u64;
    let mut blob = vec![0u8; FILE_HEADER_LEN];
    blob[0..4].copy_from_slice(&STORE_MAGIC);
    blob[4..6].copy_from_slice(&22u16.to_le_bytes());
    blob[6..8].copy_from_slice(&TableKind::DeltaLoc.as_u16().to_le_bytes());
    blob[8..16].copy_from_slice(&logical.to_le_bytes());
    blob.extend_from_slice(&payload);
    std::fs::write(dir.join("create.loc.ovf"), blob).unwrap();
}

/// A checkpoint write that runs out of space must not keep the overflow row
/// from that append. The same batch connects once writes work, including
/// after reopen.
#[test]
fn create_loc_checkpoint_enospc_drops_the_ovf_row() {
    let dir = TempDir::labeled("create-loc-ovf-rewind").unwrap();
    let loc = CreateLoc::create(dir.path()).unwrap();
    let mut n_out = vec![1u32; 1024];
    n_out[1023] = 256;
    let batch = chain(&n_out, &vec![8u64; 1024]);
    let off = loc.off.io_handle();
    rbitcoin_store::io_handle::arm_short_pwrite(off);
    let disarm = FaultGuard::handle(off);
    let err = loc.append(&batch).expect_err("create.off disk full");
    assert!(matches!(err, StoreError::Io { .. }), "{err}");
    drop(disarm);
    assert!(
        loc.ovf_rows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty(),
        "ovf row survived the failed checkpoint"
    );
    assert_eq!(loc.count(), 0);
    loc.append(&batch)
        .expect("retry once checkpoint write works");
    assert_eq!(loc.count(), 1024);
    let path = dir.path().to_path_buf();
    drop(loc);
    let loc = CreateLoc::open(&path).unwrap();
    assert_eq!(loc.range_batch(&[Fk(1024)]).unwrap()[0].unwrap().n_out, 256);
}

/// Truncating below a later overflow row keeps the earlier row without
/// rewriting the kept bytes.
#[test]
fn create_loc_truncate_keeps_count_with_loc_when_ovf_rewrite_is_full() {
    let dir = TempDir::labeled("create-loc-truncate-ovf").unwrap();
    let loc = CreateLoc::create(dir.path()).unwrap();
    let mut n_out = vec![1u32; 2048];
    n_out[1023] = 256;
    n_out[2047] = 256;
    loc.append(&chain(&n_out, &vec![8u64; 2048])).unwrap();
    let ovf = loc.ovf.io_handle();
    rbitcoin_store::io_handle::arm_short_pwrite(ovf);
    let disarm = FaultGuard::handle(ovf);
    loc.truncate_to_count(1024)
        .expect("suffix trim does not rewrite the kept overflow row");
    drop(disarm);
    assert_eq!(loc.count(), 1024);
    assert_eq!(loc.loc.data_len() / SLOT, 1024);
    assert_eq!(
        *loc.ovf_rows.read().unwrap_or_else(|e| e.into_inner()),
        vec![(1024, 1, 256)]
    );
    let path = dir.path().to_path_buf();
    drop(loc);
    let loc = CreateLoc::open(&path).unwrap();
    assert_eq!(loc.count(), 1024);
    assert_eq!(loc.range_batch(&[Fk(1024)]).unwrap()[0].unwrap().n_out, 256);
}

/// Short loc header prefixes across and inside a window drop trailing overflow
/// rows on reopen and allow subsequent overflow appends.
#[test]
fn create_loc_short_prefix_recovery_across_and_inside_window() {
    let dir = TempDir::labeled("create-loc-window-crash").unwrap();
    let loc = CreateLoc::create(dir.path()).unwrap();
    let mut n_out = vec![1u32; 1025];
    n_out[1023] = 256;
    n_out[1024] = 256;
    loc.append(&chain(&n_out, &vec![8u64; 1025])).unwrap();
    let path = dir.path().to_path_buf();
    drop(loc);
    write_loc_hwm(
        &path.join("create.loc"),
        FILE_HEADER_LEN as u64 + 1023 * SLOT,
    );
    let loc = CreateLoc::open(&path).expect("short prefix opens");
    assert_eq!(loc.count(), 1023);
    let rows = loc
        .ovf_rows
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert!(rows.iter().all(|row| row.0 <= loc.count()), "{rows:?}");

    let dir2 = TempDir::labeled("create-loc-ovf-inside-window").unwrap();
    let loc2 = CreateLoc::create(dir2.path()).unwrap();
    let mut n2 = vec![1u32; 10];
    n2[8] = 256;
    n2[9] = 256;
    loc2.append(&chain(&n2, &[8u64; 10])).unwrap();
    let path2 = dir2.path().to_path_buf();
    drop(loc2);
    write_loc_hwm(&path2.join("create.loc"), FILE_HEADER_LEN as u64 + 7 * SLOT);
    let loc2 = CreateLoc::open(&path2).expect("short prefix inside window opens");
    assert_eq!(loc2.count(), 7);
    let rows2 = loc2
        .ovf_rows
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert!(rows2.iter().all(|row| row.0 <= 7), "{rows2:?}");
    let tx = FILE_HEADER_LEN as u64 + 7 * 8;
    let sp = FILE_HEADER_LEN as u64 + 7 * IDX_STRIDE;
    loc2.append(&[rec(tx, 8, sp, 256)])
        .expect("next overflow create appends");
    assert_eq!(loc2.count(), 8);
    assert_eq!(loc2.range_batch(&[Fk(8)]).unwrap()[0].unwrap().n_out, 256);
}

/// The overflow row sits past its header. No bytes there is no row, and
/// open keeps the locator count. A failed read of the locator slot stops
/// open and leaves that count on disk. A later open cuts the create.
#[test]
fn create_loc_unreadable_slot_for_a_row_past_the_header_does_not_open() {
    let dir = TempDir::labeled("create-loc-slot-read").unwrap();
    let loc = CreateLoc::create(dir.path()).unwrap();
    loc.append(&chain(&[1, 256], &[8, 8])).unwrap();
    let path = dir.path().to_path_buf();
    drop(loc);
    let ovf = path.join("create.loc.ovf");
    let saved = std::fs::read(&ovf).unwrap();
    assert!(saved.len() as u64 > FILE_HEADER_LEN as u64 + 16);

    write_loc_hwm(&ovf, FILE_HEADER_LEN as u64);
    let f = std::fs::OpenOptions::new().write(true).open(&ovf).unwrap();
    f.set_len(FILE_HEADER_LEN as u64).unwrap();
    drop(f);
    let loc = CreateLoc::open(&path).expect("a short overflow read is no row");
    assert_eq!(loc.count(), 2);
    drop(loc);

    std::fs::write(&ovf, &saved).unwrap();
    write_loc_hwm(&ovf, FILE_HEADER_LEN as u64);
    rbitcoin_store::io_handle::arm_fail_pread_len(2, 1);
    let disarm = FaultGuard::thread();
    assert!(matches!(CreateLoc::open(&path), Err(StoreError::Io { .. })));
    drop(disarm);
    let logical = u64::from_le_bytes(
        std::fs::read(path.join("create.loc")).unwrap()[8..16]
            .try_into()
            .unwrap(),
    );
    assert_eq!(logical, FILE_HEADER_LEN as u64 + 2 * SLOT);

    let loc = CreateLoc::open(&path).expect("a readable slot cuts the create");
    assert_eq!(loc.count(), 1);
    assert!(loc
        .ovf_rows
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .is_empty());
}

#[test]
fn create_loc_published_end_window_read_and_short_pread() {
    let dir = TempDir::labeled("create-loc-snap").unwrap();
    let loc = CreateLoc::create(dir.path()).unwrap();
    loc.append(&chain(&[1], &[16])).unwrap();
    let full = loc.loc.logical_len();
    let mut plan = loc.plan_range_batch(&[Fk(1)]).unwrap();
    loc.loc.set_logical_len(FILE_HEADER_LEN as u64).unwrap();
    loc.pread_windows(&mut IoCtx::none(), &mut plan)
        .expect("in-snapshot window stays readable after a shrink");
    loc.read_planned_windows(&mut plan.windows)
        .expect("planned window pread keeps the snapshot end");
    let got = loc.finish_range_batch(&plan).unwrap();
    assert_eq!(
        got[0],
        Some(CreateLocPair {
            txout: (FILE_HEADER_LEN as u64, 16),
            spent: (FILE_HEADER_LEN as u64, 8),
            n_out: 1,
        })
    );

    match loc.range_batch(&[Fk(1)]) {
        Err(StoreError::Corrupt(msg)) => assert!(msg.contains("published"), "{msg}"),
        other => panic!("read past published end returned {other:?}"),
    }
    match loc.plan_range_batch(&[Fk(1)]) {
        Err(StoreError::Corrupt(msg)) => assert!(msg.contains("published"), "{msg}"),
        Ok(_) => panic!("a short published end still planned a window"),
        Err(other) => panic!("{other}"),
    }
    loc.loc.set_logical_len(full).unwrap();
    let mut again = loc.plan_range_batch(&[Fk(1)]).unwrap();
    loc.pread_windows(&mut IoCtx::none(), &mut again).unwrap();
    assert_eq!(loc.finish_range_batch(&again).unwrap()[0].unwrap().n_out, 1);

    let mut short_plan = loc.plan_range_batch(&[Fk(1)]).unwrap();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(loc.loc.path())
        .unwrap();
    file.set_len(FILE_HEADER_LEN as u64).unwrap();
    let err = loc
        .pread_windows(&mut IoCtx::none(), &mut short_plan)
        .unwrap_err();
    assert_eq!(err.into_io().kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn create_loc_basic_order_validation_and_helpers() {
    assert_eq!(IDX_STRIDE, 8);
    assert_eq!(3u64.saturating_mul(IDX_STRIDE), 24);
    assert_eq!(256u64.saturating_mul(IDX_STRIDE), 2048);
    assert_eq!(loc_window_need_n(3, 1, 1024), 3);
    assert_eq!(loc_window_need_n(1024, 1, 1024), 1024);
    assert_eq!(loc_window_need_n(1025, 1025, 2048), 1);
    assert_eq!(loc_window_need_n(1100, 1025, 2048), 76);
    assert_eq!(loc_window_need_n(1, 1025, 2048), 0);

    let hdr = FILE_HEADER_LEN as u64;
    let dir_zero = TempDir::labeled("create-loc-zero").unwrap();
    let loc_zero = CreateLoc::create(dir_zero.path()).unwrap();
    match loc_zero.append(&[rec(hdr, 8, hdr, 0)]) {
        Err(StoreError::Corrupt(m)) => assert!(m.contains("create n_out"), "{m}"),
        other => panic!("{other:?}"),
    }
    let dir_gap = TempDir::labeled("create-gap").unwrap();
    let loc_gap = CreateLoc::create(dir_gap.path()).unwrap();
    assert!(matches!(
        loc_gap.append(&[rec(hdr, 8, hdr, 1), rec(hdr + 16, 8, hdr + 8, 1)]),
        Err(StoreError::Corrupt(_))
    ));
    let dir = TempDir::labeled("create-loc-basic").unwrap();
    let loc = CreateLoc::create(dir.path()).unwrap();
    loc.append(&chain(&[1, 3], &[16, 32])).unwrap();
    let got = loc.range_batch(&[Fk(1), Fk(2)]).unwrap();
    assert_eq!(
        got[0],
        Some(CreateLocPair {
            txout: (hdr, 16),
            spent: (hdr, 8),
            n_out: 1,
        })
    );
    assert_eq!(
        got[1],
        Some(CreateLocPair {
            txout: (hdr + 16, 32),
            spent: (hdr + 8, 24),
            n_out: 3,
        })
    );
    let last = got[1].unwrap();
    assert_eq!(last.txout.0 + last.txout.1, hdr + 48);
    assert_eq!(last.spent.0 + last.spent.1, hdr + 32);

    let dir_ord = TempDir::labeled("create-loc-order").unwrap();
    let loc_ord = CreateLoc::create(dir_ord.path()).unwrap();
    loc_ord.append(&chain(&[1, 1, 1], &[8, 8, 8])).unwrap();
    let ord = loc_ord
        .range_batch(&[Fk(3), Fk(1), Fk(2), Fk::NULL, Fk(9)])
        .unwrap();
    assert_eq!(ord[0].unwrap().txout.0, hdr + 16);
    assert_eq!(ord[1].unwrap().txout.0, hdr);
    assert_eq!(ord[2].unwrap().txout.0, hdr + 8);
    assert_eq!((ord[3], ord[4]), (None, None));
}

#[test]
fn create_loc_multi_window_reopen_and_held() {
    let hdr = FILE_HEADER_LEN as u64;
    let dir = TempDir::labeled("create-loc-win").unwrap();
    let loc = CreateLoc::create(dir.path()).unwrap();
    loc.append(&chain(&vec![1u32; 1025], &vec![8u64; 1025]))
        .unwrap();
    assert_eq!(loc.count(), 1025);
    let got = loc.range_batch(&[Fk(1), Fk(1024), Fk(1025)]).unwrap();
    assert_eq!(got[0].unwrap().txout, (hdr, 8));
    assert_eq!(got[1].unwrap().txout, (hdr + 1023 * 8, 8));
    assert_eq!(got[2].unwrap().txout, (hdr + 1024 * 8, 8));
    assert_eq!(got[2].unwrap().spent, (hdr + 1024 * 8, 8));
    drop(loc);
    let loc = CreateLoc::open(dir.path()).unwrap();
    let re_single = loc.range_batch(&[Fk(1025)]).unwrap();
    assert_eq!(re_single[0].unwrap().txout, (hdr + 1024 * 8, 8));
    assert_eq!(re_single[0].unwrap().spent, (hdr + 1024 * 8, 8));
    let re = loc.range_batch(&[Fk(1024), Fk(1025)]).unwrap();
    assert_eq!(re[0].unwrap().txout, (hdr + 1023 * 8, 8));
    assert_eq!(re[1].unwrap().txout, (hdr + 1024 * 8, 8));
    assert_eq!(re[1].unwrap().spent, (hdr + 1024 * 8, 8));

    let dir2 = TempDir::labeled("create-loc-batch-win").unwrap();
    let loc2 = CreateLoc::create(dir2.path()).unwrap();
    loc2.append(&chain(&vec![1u32; 2000], &vec![8u64; 2000]))
        .unwrap();
    let fks = [Fk(3), Fk(50), Fk(1024), Fk(1025), Fk(2000), Fk::NULL];
    let batch = loc2.range_batch(&fks).unwrap();
    for (i, fk) in fks.iter().enumerate() {
        assert_eq!(
            batch[i],
            loc2.range_batch(&[*fk]).unwrap()[0],
            "fk={}",
            fk.0
        );
    }
    if let Ok(mut sess) = rbitcoin_store::uring_session::UringSession::try_open(
        rbitcoin_store::uring_session::DEFAULT_ENTRIES,
    ) {
        let held = loc2
            .range_batch_ctx(&fks, &mut IoCtx::held(&mut sess))
            .unwrap();
        assert_eq!(held, batch);
    }
}

#[test]
fn create_loc_overflow_u16_u32_and_corrupt_ovf() {
    let dir256 = TempDir::labeled("create-loc-256").unwrap();
    let loc = CreateLoc::create(dir256.path()).unwrap();
    loc.append(&chain(&[256], &[8])).unwrap();
    let g256 = loc.range_batch(&[Fk(1)]).unwrap()[0].unwrap();
    assert_eq!((g256.n_out, g256.spent.1), (256, 256 * 8));
    assert!(dir256.path().join("create.loc.ovf").exists());
    drop(loc);
    let loc = CreateLoc::open(dir256.path()).unwrap();
    assert_eq!(loc.range_batch(&[Fk(1)]).unwrap()[0].unwrap().n_out, 256);

    let dir_fat = TempDir::labeled("create-loc-fat").unwrap();
    let loc_fat = CreateLoc::create(dir_fat.path()).unwrap();
    loc_fat.append(&chain(&[1], &[2048])).unwrap();
    let gfat = loc_fat.range_batch(&[Fk(1)]).unwrap()[0].unwrap();
    assert_eq!((gfat.txout.1, gfat.n_out), (2048, 1));

    let dir_u32 = TempDir::labeled("create-loc-u32-ovf").unwrap();
    let len = 65536 * IDX_STRIDE;
    let loc = CreateLoc::create(dir_u32.path()).unwrap();
    loc.append(&chain(&[1], &[len])).unwrap();
    let g1 = loc.range_batch(&[Fk(1)]).unwrap()[0].unwrap();
    assert_eq!((g1.txout.1, g1.n_out), (len, 1));
    drop(loc);
    let loc = CreateLoc::open(dir_u32.path()).unwrap();
    let g1 = loc.range_batch(&[Fk(1)]).unwrap()[0].unwrap();
    assert_eq!((g1.txout.1, g1.n_out), (len, 1));
    assert_eq!(ovf_data_len(dir_u32.path()), 16);

    let dir_nout = TempDir::labeled("create-loc-u16-nout").unwrap();
    let loc = CreateLoc::create(dir_nout.path()).unwrap();
    loc.append(&chain(&[65536], &[8])).unwrap();
    let gn = loc.range_batch(&[Fk(1)]).unwrap()[0].unwrap();
    assert_eq!((gn.n_out, gn.spent.1), (65536, 65536 * IDX_STRIDE));
    drop(loc);
    let loc = CreateLoc::open(dir_nout.path()).unwrap();
    assert_eq!(loc.range_batch(&[Fk(1)]).unwrap()[0].unwrap().n_out, 65536);
    assert_eq!(ovf_data_len(dir_nout.path()), 16);

    let dir_row = TempDir::labeled("create-ovf-row").unwrap();
    let loc = CreateLoc::create(dir_row.path()).unwrap();
    loc.append(&chain(&[300], &[56])).unwrap();
    drop(loc);
    let loc = CreateLoc::open(dir_row.path()).unwrap();
    assert_eq!(
        *loc.ovf_rows.read().unwrap_or_else(|e| e.into_inner()),
        vec![(1, 7, 300)]
    );
    let gr = loc.range_batch(&[Fk(1)]).unwrap()[0].unwrap();
    assert_eq!((gr.n_out, gr.txout), (300, (FILE_HEADER_LEN as u64, 56)));
    drop(loc);
    std::fs::remove_file(dir_row.path().join("create.loc.ovf")).unwrap();
    let loc_missing = CreateLoc::open(dir_row.path()).unwrap();
    match loc_missing.range_batch(&[Fk(1)]) {
        Err(StoreError::Corrupt(m)) => assert!(m.contains("overflow missing"), "{m}"),
        other => panic!("{other:?}"),
    }

    let ragged = TempDir::labeled("create-ovf-ragged").unwrap();
    let loc = CreateLoc::create(ragged.path()).unwrap();
    loc.ovf.set_logical_len(FILE_HEADER_LEN as u64 + 4).unwrap();
    drop(loc);
    match CreateLoc::open(ragged.path()) {
        Err(StoreError::Corrupt(m)) => assert!(m.contains("ovf size"), "{m}"),
        Ok(_) => panic!("open accepted a ragged overflow file"),
        Err(other) => panic!("{other}"),
    }
}

#[test]
fn create_loc_mixed_window_overflow_and_held() {
    let hdr = FILE_HEADER_LEN as u64;
    let dir = TempDir::labeled("create-loc-mix").unwrap();
    let loc = CreateLoc::create(dir.path()).unwrap();
    let mut n_out = vec![1u32; 16];
    n_out[7] = 256;
    loc.append(&chain(&n_out, &[8u64; 16])).unwrap();
    let got = loc.range_batch(&[Fk(8), Fk(1), Fk(16)]).unwrap();
    assert_eq!(
        (got[0].unwrap().n_out, got[0].unwrap().spent.1),
        (256, 256 * 8)
    );
    assert_eq!((got[1].unwrap().n_out, got[2].unwrap().n_out), (1, 1));
    assert_eq!(got[0].unwrap().spent.0, hdr + 7 * 8);
    assert_eq!(got[2].unwrap().spent.0, hdr + 7 * 8 + 256 * 8 + 7 * 8);
    if let Ok(mut sess) = rbitcoin_store::uring_session::UringSession::try_open(
        rbitcoin_store::uring_session::DEFAULT_ENTRIES,
    ) {
        let held = loc
            .range_batch_ctx(&[Fk(8), Fk(1), Fk(16)], &mut IoCtx::held(&mut sess))
            .unwrap();
        assert_eq!(held, got);
    }

    let dir2 = TempDir::labeled("create-loc-mix-u32").unwrap();
    let loc2 = CreateLoc::create(dir2.path()).unwrap();
    let mut lens = vec![8u64; 8];
    lens[3] = 65536 * IDX_STRIDE;
    loc2.append(&chain(&[1u32; 8], &lens)).unwrap();
    let got2 = loc2.range_batch(&[Fk(4), Fk(1), Fk(8)]).unwrap();
    assert_eq!(
        (got2[0].unwrap().txout.1, got2[1].unwrap().txout.1),
        (65536 * IDX_STRIDE, 8)
    );
    assert_eq!(
        got2[2].unwrap().txout.0,
        hdr + 3 * 8 + 65536 * IDX_STRIDE + 3 * 8
    );
}

#[test]
fn create_loc_v22_legacy_ovf_migration_and_order() {
    let dir = TempDir::labeled("create-ovf-v22-one").unwrap();
    let loc = CreateLoc::create(dir.path()).unwrap();
    loc.append(&chain(&[300], &[56])).unwrap();
    drop(loc);
    write_legacy_create_ovf_v22(dir.path(), &[(1, 7, 300)]);
    let loc = CreateLoc::open(dir.path()).unwrap();
    assert_eq!(
        *loc.ovf_rows.read().unwrap_or_else(|e| e.into_inner()),
        vec![(1, 7, 300)]
    );
    let g = loc.range_batch(&[Fk(1)]).unwrap()[0].unwrap();
    assert_eq!((g.n_out, g.spent.1), (300, 300 * IDX_STRIDE));

    let bad = TempDir::labeled("create-ovf-v22-short").unwrap();
    drop(CreateLoc::create(bad.path()).unwrap());
    write_legacy_create_ovf_v22(bad.path(), &[]);
    let path = bad.path().join("create.loc.ovf");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(FILE_HEADER_LEN);
    bytes.extend_from_slice(&[1, 2, 3, 4]);
    let logical = bytes.len() as u64;
    bytes[8..16].copy_from_slice(&logical.to_le_bytes());
    std::fs::write(&path, &bytes).unwrap();
    match CreateLoc::open(bad.path()) {
        Err(StoreError::Corrupt(m)) => assert!(m.contains("ovf size"), "{m}"),
        Ok(_) => panic!("open accepted a short v22 overflow file"),
        Err(other) => panic!("{other}"),
    }

    let dir4 = TempDir::labeled("create-loc-ovf12").unwrap();
    let loc4 = CreateLoc::create(dir4.path()).unwrap();
    loc4.append(&chain(&[256, 256, 256, 256], &[8, 8, 8, 8]))
        .unwrap();
    drop(loc4);
    write_legacy_create_ovf_v22(
        dir4.path(),
        &[(1, 1, 256), (2, 1, 256), (3, 1, 256), (4, 1, 256)],
    );
    assert_eq!(ovf_data_len(dir4.path()), 48);
    let loc4 = CreateLoc::open(dir4.path()).unwrap();
    for g in loc4.range_batch(&[Fk(1), Fk(2), Fk(3), Fk(4)]).unwrap() {
        assert_eq!(
            (g.unwrap().n_out, g.unwrap().spent.1),
            (256, 256 * IDX_STRIDE)
        );
    }
    assert_eq!(ovf_data_len(dir4.path()), 64);

    for (label, rows) in [
        ("create-ovf-fk0", &[(0, 1, 1)][..]),
        ("create-ovf-order", &[(2, 1, 1), (1, 1, 1)][..]),
    ] {
        let d = TempDir::labeled(label).unwrap();
        drop(CreateLoc::create(d.path()).unwrap());
        write_legacy_create_ovf_v22(d.path(), rows);
        let before = std::fs::read(d.path().join("create.loc.ovf")).unwrap();
        assert!(CreateLoc::open(d.path()).is_err());
        assert_eq!(
            std::fs::read(d.path().join("create.loc.ovf")).unwrap(),
            before
        );
    }
}

#[test]
fn create_loc_extract_pairs_ovf_resume_and_cursor_skip() {
    let n = 40usize;
    let mut buf = Vec::with_capacity(2 * n);
    for i in 0..n {
        if i == 20 {
            buf.extend([0u8, 0]);
        } else {
            buf.extend([(i % 5 + 1) as u8, (i % 3 + 1) as u8]);
        }
    }
    let ovf = vec![(21u64, 300u32, 70_000u32)];
    let win = LocWinRead {
        job_lo: 0,
        job_hi: n,
        win_first: 1,
        n,
        tx0: 4096,
        sp0: 8192,
        buf,
    };
    let jobs: Vec<(usize, u64)> = (0..n).map(|i| (i, 1 + i as u64)).collect();
    let mut want = vec![None; n];
    let end = extract_pairs_ovf(&win, &ovf, &jobs, &mut want, ExtractAt::start(&win), n).unwrap();
    assert_eq!(end.i, n);
    assert_eq!(want[20].unwrap().n_out, 70_000);

    let mut got = vec![None; n];
    let Err(ExtractFail::NeedOvf(at)) =
        extract_pairs_no_ovf(&win, &jobs, &mut got, ExtractAt::start(&win))
    else {
        panic!("slot 20 needs the overflow rows");
    };
    assert_eq!(at.i, 16);
    assert!(got[..16].iter().all(Option::is_some));
    let next = extract_pairs_ovf(&win, &ovf, &jobs, &mut got, at, 24).unwrap();
    assert_eq!(next.i, 24);
    assert!(extract_pairs_no_ovf(&win, &jobs, &mut got, next).is_ok());
    assert_eq!(got, want);

    let win2 = LocWinRead {
        job_lo: 0,
        job_hi: 2,
        win_first: 1,
        n: 16,
        tx0: 0,
        sp0: 0,
        buf: vec![1u8; 32],
    };
    let mut out = [None, None];
    let resumed = extract_pairs_no_ovf(
        &win2,
        &[(0usize, 1u64), (1, 9)],
        &mut out,
        ExtractAt {
            i: 8,
            j: 0,
            tx: 100,
            sp: 200,
        },
    );
    assert!(resumed.is_ok());
    assert!(out[0].is_none(), "a job behind the cursor stays empty");
    assert_eq!(
        out[1],
        Some(CreateLocPair {
            txout: (100, IDX_STRIDE),
            spent: (200, IDX_STRIDE),
            n_out: 1,
        })
    );
}

/// The crash window after the loc header shrinks but before off/ovf fit:
/// state 3000 -> 1024 with off/ovf left long. Open keeps the locator prefix.
#[test]
fn create_loc_truncate_loc_first_crash_window() {
    let dir = TempDir::labeled("create-trunc-order").unwrap();
    let loc = CreateLoc::create(dir.path()).unwrap();
    let mut n_out = vec![1u32; 3000];
    n_out[1023] = 256;
    n_out[2046] = 300;
    let txout_len = vec![8u64; 3000];
    loc.append(&chain(&n_out, &txout_len)).unwrap();
    assert_eq!(loc.count(), 3000);
    loc.loc
        .set_logical_len(FILE_HEADER_LEN as u64 + 1024 * SLOT)
        .unwrap();
    let path = dir.path().to_path_buf();
    drop(loc);
    let loc = CreateLoc::open(&path).unwrap();
    assert_eq!(loc.count(), 1024, "loc header is the prefix");
    let rows = loc
        .ovf_rows
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    assert_eq!(rows, vec![(1024, 1, 256)]);
    let g = loc.range_batch(&[Fk(1024)]).unwrap()[0].unwrap();
    assert_eq!((g.n_out, g.txout.1), (256, 8));
    assert_eq!(loc.off.logical_len(), FILE_HEADER_LEN as u64 + 16);
    assert_eq!(loc.ovf.logical_len(), FILE_HEADER_LEN as u64 + 16);
}
