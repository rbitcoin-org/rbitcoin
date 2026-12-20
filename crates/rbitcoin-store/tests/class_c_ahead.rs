//! Class C flushes publish `store/guard/class_c` before the live pages.
//! Open restores that forward image before any slot read.
use crate::testutil::tmp;
use rbitcoin_primitives::Fk;
use rbitcoin_store::header_table::block_header_hash;
use rbitcoin_store::header_table::HeaderRecord;
use rbitcoin_store::store::Store;
use rbitcoin_store::tx_table::{InputRecord, OutputRecord, TxRecord};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

fn coinbase(h: u32) -> (TxRecord, Vec<InputRecord>, Vec<OutputRecord>) {
    let mut txid = [0u8; 32];
    txid[..4].copy_from_slice(&h.to_le_bytes());
    txid[31] = 0xD9;
    (
        TxRecord {
            txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        vec![InputRecord::coinbase(u32::MAX, vec![0x01], vec![])],
        vec![OutputRecord::unspent(50, vec![0x51])],
    )
}

fn hdr(prev: Fk, parent_hash: [u8; 32], h: u32, merkle: [u8; 32]) -> HeaderRecord {
    let version = 1i32;
    let timestamp = h + 1;
    let bits = 0x207f_ffff;
    let hash = if prev.is_null() {
        block_header_hash(version, &[0u8; 32], &merkle, timestamp, bits, h)
    } else {
        block_header_hash(version, &parent_hash, &merkle, timestamp, bits, h)
    };
    HeaderRecord {
        prev_fk: prev,
        version,
        timestamp,
        bits,
        nonce: h,
        merkle_root: merkle,
        hash,
        size: 0,
        weight: 0,
    }
}

/// Zero the first bytes and the 4 KiB block that holds the 512th range
/// onwards. The write-ahead image is the only copy left.
fn zero_header_and_block(path: &Path) {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(&[0u8; 4096]).unwrap();
    file.seek(SeekFrom::Start(4096)).unwrap();
    file.write_all(&[0u8; 4096]).unwrap();
    file.sync_all().unwrap();
    let mut check = [1u8; 4096];
    file.seek(SeekFrom::Start(0)).unwrap();
    file.read_exact(&mut check).unwrap();
    assert_eq!(check, [0u8; 4096]);
}

fn class_c_mark(dir: &Path) -> PathBuf {
    dir.join(rbitcoin_store::page_guard::CLASS_C_MARK)
}

#[test]
fn header_txs_pair_crash_and_retry_restore_from_one_mark() {
    let write = rbitcoin_store::ClassCWrite::for_test();

    // Crash between first and count with torn live pages restores both columns.
    let dir = tmp("class-c-ahead");
    let body = dir.join("header_txs_first.body");
    {
        let t = rbitcoin_store::HeaderTxsTable::create(&dir).unwrap();
        t.put_range(&write, Fk(1), Fk(1), 1).unwrap();
        t.flush().unwrap();
        t.put_range(&write, Fk(1), Fk(5), 3).unwrap();
        rbitcoin_store::chain::fail_next_header_txs_flush_after_first(&body);
        assert!(t.flush().is_err() && class_c_mark(&dir).is_file());
    }
    zero_header_and_block(&dir.join("header_txs_first.body"));
    zero_header_and_block(&dir.join("header_txs_count.body"));
    let t = rbitcoin_store::HeaderTxsTable::open(&dir).unwrap();
    assert_eq!((t.first.get(0).unwrap(), t.count.get(0).unwrap()), (5, 3));
    assert!(!class_c_mark(&dir).exists());
    let _ = std::fs::remove_dir_all(&dir);

    // Retry rewriting one sidecar after a split crash still restores the pair.
    let dir2 = tmp("class-c-ahead");
    let body2 = dir2.join("header_txs_first.body");
    {
        let t = rbitcoin_store::HeaderTxsTable::create(&dir2).unwrap();
        t.put_range(&write, Fk(1), Fk(1), 1).unwrap();
        t.flush().unwrap();
        t.put_range(&write, Fk(1), Fk(5), 3).unwrap();
        rbitcoin_store::chain::fail_next_header_txs_flush_after_first(&body2);
        assert!(t.flush().is_err());
        rbitcoin_store::chain::fail_next_array_flush_after_ahead(&body2);
        assert!(t.flush().is_err());
    }
    let t = rbitcoin_store::HeaderTxsTable::open(&dir2).unwrap();
    assert_eq!((t.first.get(0).unwrap(), t.count.get(0).unwrap()), (5, 3));
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn header_txs_flush_dirsyncs_the_pair_once() {
    let dir = tmp("class-c-ahead");
    let t = rbitcoin_store::HeaderTxsTable::create(&dir).unwrap();
    let write = rbitcoin_store::ClassCWrite::for_test();
    t.put_range(&write, Fk(1), Fk(1), 1).unwrap();
    rbitcoin_store::file::arm_fsync_dir_trace();
    t.flush().unwrap();
    let dirs = rbitcoin_store::file::take_fsynced_dirs();
    #[cfg(unix)]
    {
        let guard = dir.join("guard");
        assert_eq!(
            dirs.iter().filter(|p| p.as_path() == guard).count(),
            2,
            "the pair should sync guard/ once after the sidecars and once after the unlinks, got {dirs:?}"
        );
        assert!(
            dirs.iter().any(|p| p == &dir),
            "creating guard/ must sync the store directory, got {dirs:?}"
        );
    }
    // Windows `fsync_parent_dir` is a no-op, so the trace stays empty.
    #[cfg(not(unix))]
    drop(dirs);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn torn_header_txs_block_restores_from_ahead_image() {
    let dir = tmp("class-c-ahead");
    let (h600, h601);
    {
        let s = Store::create_tiny(&dir).unwrap();
        let write = rbitcoin_store::ClassCWrite::for_test();
        let mut parent_hash = [0u8; 32];
        let mut prev = Fk::NULL;
        let mut last = None;
        for h in 0..600u32 {
            let (rec, ins, outs) = coinbase(h);
            let tx = s
                .put_tx_full_batch_indexed(&[(rec, ins, outs)], true)
                .unwrap()[0];
            let txid = s.txs.body_txid(tx).unwrap();
            let header = hdr(prev, parent_hash, h, txid);
            parent_hash = header.hash;
            let hfk = s.put_header(&header).unwrap();
            s.header_txs.put_range(&write, hfk, tx, 1).unwrap();
            prev = hfk;
            last = Some(hfk);
        }
        s.header_txs.flush().unwrap();
        h600 = last.unwrap();
        assert!(s.header_txs.has_body(h600).unwrap());

        // The 601st range starts in the block that holds ranges 510..=599.
        let (rec, ins, outs) = coinbase(600);
        let tx = s
            .put_tx_full_batch_indexed(&[(rec, ins, outs)], true)
            .unwrap()[0];
        let txid = s.txs.body_txid(tx).unwrap();
        let header = hdr(prev, parent_hash, 600, txid);
        let hfk = s.put_header(&header).unwrap();
        s.header_txs.put_range(&write, hfk, tx, 1).unwrap();
        h601 = hfk;
        rbitcoin_store::chain::fail_next_array_flush_after_ahead(
            &dir.join("header_txs_first.body"),
        );
        assert!(
            s.header_txs.flush().is_err(),
            "the failpoint must stop before the payload flush"
        );
        assert!(class_c_mark(&dir).is_file());
    }

    zero_header_and_block(&dir.join("header_txs_first.body"));
    zero_header_and_block(&dir.join("header_txs_count.body"));
    let s = Store::open_tiny(&dir).unwrap();
    assert!(
        s.header_txs.has_body(h600).unwrap(),
        "the committed 600th range was lost"
    );
    assert!(
        s.header_txs.has_body(h601).unwrap(),
        "the write-ahead 601st range was lost"
    );
    assert_eq!(
        s.header_txs.get_range(h601).unwrap().map(|(f, n)| (f.0, n)),
        Some((601, 1))
    );
    assert_eq!(
        s.header_txs
            .get_range(Fk(1))
            .unwrap()
            .map(|(f, n)| (f.0, n)),
        Some((1, 1)),
        "the page-zero range was not restored"
    );
    assert!(!class_c_mark(&dir).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn leftover_ahead_pages_survive_a_later_write() {
    let dir = tmp("class-c-ahead");
    {
        let s = Store::create_tiny(&dir).unwrap();
        let write = rbitcoin_store::ClassCWrite::for_test();
        let mut parent_hash = [0u8; 32];
        let mut prev = Fk::NULL;
        for h in 0..1100u32 {
            let (rec, ins, outs) = coinbase(h);
            let tx = s
                .put_tx_full_batch_indexed(&[(rec, ins, outs)], true)
                .unwrap()[0];
            let txid = s.txs.body_txid(tx).unwrap();
            let header = hdr(prev, parent_hash, h, txid);
            parent_hash = header.hash;
            let hfk = s.put_header(&header).unwrap();
            s.header_txs.put_range(&write, hfk, tx, 1).unwrap();
            prev = hfk;
            if h == 599 {
                s.header_txs.flush().unwrap();
            }
        }
        rbitcoin_store::chain::fail_next_array_flush_after_payload(
            &dir.join("header_txs_first.body"),
        );
        assert!(
            s.header_txs.flush().is_err(),
            "the failpoint must leave the sidecar after a successful payload"
        );
        assert!(class_c_mark(&dir).is_file());

        let (rec, ins, outs) = coinbase(1100);
        let tx = s
            .put_tx_full_batch_indexed(&[(rec, ins, outs)], true)
            .unwrap()[0];
        let txid = s.txs.body_txid(tx).unwrap();
        let header = hdr(prev, parent_hash, 1100, txid);
        let hfk = s.put_header(&header).unwrap();
        s.header_txs.put_range(&write, hfk, tx, 1).unwrap();
        rbitcoin_store::chain::fail_next_array_flush_after_ahead(
            &dir.join("header_txs_first.body"),
        );
        assert!(
            s.header_txs.flush().is_err(),
            "the later write must replace the sidecar"
        );
    }

    let first = dir.join("header_txs_first.body");
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&first)
        .unwrap();
    file.seek(SeekFrom::Start(4096)).unwrap();
    file.write_all(&[0u8; 4096]).unwrap();
    file.sync_all().unwrap();
    drop(file);

    let s = Store::open_tiny(&dir).unwrap();
    assert!(
        s.header_txs.has_body(Fk(600)).unwrap(),
        "the committed range on the first page was lost"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `confirmed[]` sidecar's rename must be durable before the payload
/// write it guards, and its unlink after it: one directory sync each.
#[test]
fn confirmed_flush_dirsyncs_the_sidecar_before_the_payload() {
    use rbitcoin_primitives::Height;
    use rbitcoin_store::chain::ConfirmedTable;
    let dir = rbitcoin_store::testutil::TempDir::labeled("confirmed-dirsync").unwrap();
    let path = dir.path.join("confirmed.body");
    let t = ConfirmedTable::create(&dir.path).unwrap();
    let write = rbitcoin_store::ClassCWrite::for_test();
    t.set(&write, Height(0), Fk(1)).unwrap();
    rbitcoin_store::chain::fail_next_array_flush_after_ahead(&path);
    rbitcoin_store::file::arm_fsync_dir_trace();
    assert!(t.flush().is_err(), "the failpoint stops before the payload");
    let before_payload = rbitcoin_store::file::take_fsynced_dirs();
    rbitcoin_store::file::arm_fsync_dir_trace();
    t.flush().unwrap();
    let full = rbitcoin_store::file::take_fsynced_dirs();
    #[cfg(unix)]
    {
        let guard = dir.path.join("guard");
        assert!(
            before_payload.iter().any(|p| p == &guard),
            "the sidecar rename must reach guard/ before the payload, got {before_payload:?}"
        );
        assert!(
            before_payload.iter().any(|p| p == dir.path()),
            "creating guard/ must sync the store directory, got {before_payload:?}"
        );
        assert_eq!(
            full.iter().filter(|p| p.as_path() == guard).count(),
            2,
            "one sync after the sidecar and one after the unlink, got {full:?}"
        );
    }
    // Windows `fsync_parent_dir` is a no-op, so the trace stays empty.
    #[cfg(not(unix))]
    drop((before_payload, full));
}

/// Torn page-0/tip-block restores on grow, block-aligned shrink, shrink to
/// empty, and replay when the sidecar remains after payload flush.
#[test]
fn confirmed_torn_page_zero_shrink_and_after_payload_replay() {
    use rbitcoin_primitives::Height;
    use rbitcoin_store::chain::ConfirmedTable;
    let write = rbitcoin_store::ClassCWrite::for_test();

    // Grow past page 0 (height 600).
    let d1 = rbitcoin_store::testutil::TempDir::labeled("confirmed-ahead").unwrap();
    let p1 = d1.path.join("confirmed.body");
    {
        let t = ConfirmedTable::create(&d1.path).unwrap();
        for h in 0..600u32 {
            t.set(&write, Height(h), Fk(u64::from(h) + 1)).unwrap();
        }
        t.flush().unwrap();
        t.set(&write, Height(600), Fk(601)).unwrap();
        rbitcoin_store::chain::fail_next_array_flush_after_ahead(&p1);
        assert!(t.flush().is_err() && class_c_mark(&d1.path).is_file());
    }
    zero_header_and_block(&p1);
    let t = ConfirmedTable::open(&d1.path).unwrap();
    assert_eq!(
        (
            t.tip_height(),
            t.get(Height(0)).unwrap(),
            t.get(Height(599)).unwrap(),
            t.get(Height(600)).unwrap(),
            class_c_mark(&d1.path).exists(),
        ),
        (
            Some(Height(600)),
            Some(Fk(1)),
            Some(Fk(600)),
            Some(Fk(601)),
            false
        )
    );

    // Block-aligned shrink (16 B header + 510 slots == 4 KiB).
    let d2 = rbitcoin_store::testutil::TempDir::labeled("confirmed-aligned").unwrap();
    let p2 = d2.path.join("confirmed.body");
    {
        let t = ConfirmedTable::create(&d2.path).unwrap();
        for h in 0..512u32 {
            t.set(&write, Height(h), Fk(u64::from(h) + 1)).unwrap();
        }
        t.flush().unwrap();
        t.disconnect_tip(&write, Height(511)).unwrap();
        t.disconnect_tip(&write, Height(510)).unwrap();
        rbitcoin_store::chain::fail_next_array_flush_after_ahead(&p2);
        assert!(t.flush().is_err() && class_c_mark(&d2.path).is_file());
    }
    zero_header_and_block(&p2);
    let t = ConfirmedTable::open(&d2.path).unwrap();
    assert_eq!(
        (
            t.tip_height(),
            t.get(Height(0)).unwrap(),
            t.get(Height(509)).unwrap()
        ),
        (Some(Height(509)), Some(Fk(1)), Some(Fk(510)))
    );

    // Shrink to empty.
    let d3 = rbitcoin_store::testutil::TempDir::labeled("confirmed-empty").unwrap();
    let p3 = d3.path.join("confirmed.body");
    {
        let t = ConfirmedTable::create(&d3.path).unwrap();
        t.set(&write, Height(0), Fk(1)).unwrap();
        t.flush().unwrap();
        t.disconnect_tip(&write, Height(0)).unwrap();
        rbitcoin_store::chain::fail_next_array_flush_after_ahead(&p3);
        assert!(t.flush().is_err() && class_c_mark(&d3.path).is_file());
    }
    zero_header_and_block(&p3);
    let t = ConfirmedTable::open(&d3.path).unwrap();
    assert_eq!(
        (t.tip_height(), class_c_mark(&d3.path).exists()),
        (None, false)
    );

    // Sidecar left after payload landed replays cleanly.
    let d4 = rbitcoin_store::testutil::TempDir::labeled("confirmed-after").unwrap();
    let p4 = d4.path.join("confirmed.body");
    {
        let t = ConfirmedTable::create(&d4.path).unwrap();
        for h in 0..520u32 {
            t.set(&write, Height(h), Fk(u64::from(h) + 1)).unwrap();
        }
        rbitcoin_store::chain::fail_next_array_flush_after_payload(&p4);
        assert!(t.flush().is_err() && class_c_mark(&d4.path).is_file());
    }
    let t = ConfirmedTable::open(&d4.path).unwrap();
    assert_eq!(
        (
            t.tip_height(),
            t.get(Height(0)).unwrap(),
            t.get(Height(519)).unwrap(),
            class_c_mark(&d4.path).exists(),
        ),
        (Some(Height(519)), Some(Fk(1)), Some(Fk(520)), false)
    );
}

#[test]
fn one_header_txs_failpoint_does_not_clear_another_path() {
    let a = rbitcoin_store::testutil::TempDir::labeled("ahead-a").unwrap();
    let b = rbitcoin_store::testutil::TempDir::labeled("ahead-b").unwrap();
    let ta = rbitcoin_store::HeaderTxsTable::create(&a.path).unwrap();
    let tb = rbitcoin_store::HeaderTxsTable::create(&b.path).unwrap();
    let write = rbitcoin_store::ClassCWrite::for_test();
    ta.put_range(&write, Fk(1), Fk(1), 1).unwrap();
    tb.put_range(&write, Fk(1), Fk(1), 1).unwrap();
    let pa = a.path.join("header_txs_first.body");
    let pb = b.path.join("header_txs_first.body");
    rbitcoin_store::chain::fail_next_array_flush_after_ahead(&pa);
    rbitcoin_store::chain::fail_next_array_flush_after_ahead(&pb);
    assert!(tb.flush().is_err(), "path b was armed");
    assert!(
        ta.flush().is_err(),
        "arming path b cleared the failpoint for path a"
    );
    rbitcoin_store::chain::fail_next_array_flush_after_payload(&pa);
    rbitcoin_store::chain::fail_next_array_flush_after_payload(&pb);
    assert!(tb.flush().is_err(), "path b payload failpoint was armed");
    assert!(
        ta.flush().is_err(),
        "arming path b cleared the payload failpoint for path a"
    );
}

#[cfg(debug_assertions)]
#[test]
fn confirmed_mixed_committed_slot_restores_from_ahead() {
    use rbitcoin_primitives::Height;
    use rbitcoin_store::chain::ConfirmedTable;
    let write = rbitcoin_store::ClassCWrite::for_test();

    for (label, count, target, val, checks) in [
        (
            "c-one-page",
            80u32,
            40u32,
            9_001u64,
            [(39u32, 40u64), (40, 9_001), (41, 42)],
        ),
        (
            "c-from-first",
            600,
            0,
            9_002,
            [(0, 9_002), (1, 2), (599, 600)],
        ),
    ] {
        let dir = rbitcoin_store::testutil::TempDir::labeled(label).unwrap();
        let path = dir.path.join("confirmed.body");
        {
            let t = ConfirmedTable::create(&dir.path).unwrap();
            for h in 0..count {
                t.set(&write, Height(h), Fk(u64::from(h) + 1)).unwrap();
            }
            t.flush().unwrap();
            t.set(&write, Height(target), Fk(val)).unwrap();
            rbitcoin_store::chain::fail_next_array_flush_after_ahead(&path);
            assert!(t.flush().is_err() && class_c_mark(&dir.path).is_file());
        }
        zero_header_and_block(&path);
        let t = ConfirmedTable::open(&dir.path).unwrap();
        for (h, want) in checks {
            assert_eq!(t.get(Height(h)).unwrap(), Some(Fk(want)), "{label} h={h}");
        }
        assert_eq!(t.tip_height(), Some(Height(count - 1)), "{label}");
    }
}

/// An fd-only `header_txs` pair lands under one mark: a split failure restores
/// via the armed mark, and reads/flush refuse until reopen.
#[cfg(debug_assertions)]
#[test]
fn fd_only_header_txs_pair_mark_restore_and_read_refusal() {
    use rbitcoin_store::chain::HeaderTxsTable;
    let write = rbitcoin_store::ClassCWrite::for_test();

    let d1 = rbitcoin_store::testutil::TempDir::labeled("c-fd-pair").unwrap();
    {
        let t = HeaderTxsTable::create(&d1.path).unwrap();
        t.put_range(&write, Fk(1), Fk(1), 1).unwrap();
        t.flush().unwrap();
    }
    {
        let t = rbitcoin_store::array_table::with_class_c_inram_max_bytes(0, || {
            HeaderTxsTable::open(&d1.path).unwrap()
        });
        rbitcoin_store::chain::fail_next_fd_write_before_live(
            &d1.path.join("header_txs_count.body"),
        );
        assert!(t.put_range(&write, Fk(1), Fk(5), 3).is_err());
    }
    assert!(rbitcoin_store::page_guard::restore_store_group(
        &d1.path,
        rbitcoin_store::page_guard::CLASS_C_MARK,
    )
    .unwrap());
    assert_eq!(
        HeaderTxsTable::open(&d1.path)
            .unwrap()
            .get_range(Fk(1))
            .unwrap(),
        Some((Fk(5), 3))
    );

    let d2 = rbitcoin_store::testutil::TempDir::labeled("c-fd-pair-read").unwrap();
    {
        let t = HeaderTxsTable::create(&d2.path).unwrap();
        t.put_range(&write, Fk(1), Fk(1), 1).unwrap();
        t.flush().unwrap();
    }
    {
        let t = rbitcoin_store::array_table::with_class_c_inram_max_bytes(0, || {
            HeaderTxsTable::open(&d2.path).unwrap()
        });
        rbitcoin_store::chain::fail_next_fd_write_before_live(
            &d2.path.join("header_txs_count.body"),
        );
        assert!(t.put_range(&write, Fk(1), Fk(5), 3).is_err());
        assert!(matches!(
            t.get_range(Fk(1)),
            Err(rbitcoin_store::error::StoreError::Rejected(_))
        ));
        assert!(t.flush().is_err(), "flush passed over a torn pair");
    }
    assert_eq!(
        HeaderTxsTable::open(&d2.path)
            .unwrap()
            .get_range(Fk(1))
            .unwrap(),
        Some((Fk(5), 3))
    );
}

/// A `confirmed` table of `n` flushed slots, reopened fd-only.
#[cfg(debug_assertions)]
fn fd_only_confirmed(dir: &Path, n: u32) -> rbitcoin_store::chain::ConfirmedTable {
    use rbitcoin_primitives::Height;
    use rbitcoin_store::chain::ConfirmedTable;
    {
        let t = ConfirmedTable::create(dir).unwrap();
        let write = rbitcoin_store::ClassCWrite::for_test();
        for h in 0..n {
            t.set(&write, Height(h), Fk(u64::from(h) + 1)).unwrap();
        }
        t.flush().unwrap();
    }
    let t = rbitcoin_store::array_table::with_class_c_inram_max_bytes(0, || {
        ConfirmedTable::open(dir).unwrap()
    });
    assert_eq!(t.arr.l2_resident_bytes(), 0, "not fd-only");
    t
}

/// Two far-apart overwrites in one fd write image their own two pages, not
/// every page between them.
#[cfg(debug_assertions)]
#[test]
fn sparse_fd_write_images_only_its_pages() {
    use rbitcoin_primitives::Height;
    let dir = rbitcoin_store::testutil::TempDir::labeled("c-fd-sparse").unwrap();
    let t = fd_only_confirmed(&dir.path, 5000);
    rbitcoin_store::chain::fail_next_fd_write_before_live(&dir.path.join("confirmed.body"));
    let write = rbitcoin_store::ClassCWrite::for_test();
    // Slot 10 is on page 0 and slot 4000 on page 7.
    assert!(t
        .set_many(&write, &[(Height(10), Fk(7)), (Height(4000), Fk(8))])
        .is_err());
    let mark = std::fs::metadata(class_c_mark(&dir.path)).unwrap().len();
    assert!(
        mark < 3 * 4096,
        "two slots armed {mark} bytes of page images"
    );
}

/// An fd-only truncate refuses while a mark is armed and after a failed
/// `guard/` dir sync (even though the mark was unlinked).
#[cfg(debug_assertions)]
#[test]
fn fd_truncate_refuses_under_armed_mark_and_failed_dir_sync() {
    use rbitcoin_primitives::Height;
    let write = rbitcoin_store::ClassCWrite::for_test();

    let d1 = rbitcoin_store::testutil::TempDir::labeled("c-fd-trunc").unwrap();
    let t = fd_only_confirmed(&d1.path, 5000);
    rbitcoin_store::chain::fail_next_fd_write_before_live(&d1.path.join("confirmed.body"));
    assert!(t.set(&write, Height(10), Fk(7)).is_err() && class_c_mark(&d1.path).is_file());
    assert!(matches!(
        t.disconnect_tip(&write, Height(4999)),
        Err(rbitcoin_store::error::StoreError::Rejected(_))
    ));
    assert_eq!(t.tip_height(), Some(Height(4999)));

    let d2 = rbitcoin_store::testutil::TempDir::labeled("c-fd-dirsync").unwrap();
    let t = fd_only_confirmed(&d2.path, 5000);
    rbitcoin_store::page_guard::fail_next_mark_dir_sync(&d2.path.join("guard"));
    assert!(t.set(&write, Height(10), Fk(7)).is_err() && !class_c_mark(&d2.path).exists());
    assert!(matches!(
        t.disconnect_tip(&write, Height(4999)),
        Err(rbitcoin_store::error::StoreError::Rejected(_))
    ));
    assert_eq!(t.tip_height(), Some(Height(4999)));
    assert!(t.set(&write, Height(11), Fk(8)).is_err() && t.flush().is_err());
}

/// Each `header_txs` column picks RAM or fd from its own length. A pair whose
/// lengths straddle the RAM cap would open as one fd column and one RAM
/// column, and no single mark covers a write to that pair. Open refuses it.
#[test]
fn header_txs_pair_on_two_tiers_refuses_open() {
    use rbitcoin_store::chain::HeaderTxsTable;
    let dir = rbitcoin_store::testutil::TempDir::labeled("c-mixed-pair").unwrap();
    let write = rbitcoin_store::ClassCWrite::for_test();
    {
        let t = HeaderTxsTable::create(&dir.path).unwrap();
        t.put_range(&write, Fk(1), Fk(1), 1).unwrap();
        t.first.set_zero_gap(&write, 1, 2).unwrap();
        t.flush().unwrap();
        assert_eq!((t.first.len(), t.count.len()), (2, 1));
    }
    let opened = rbitcoin_store::array_table::with_class_c_inram_max_bytes(8, || {
        HeaderTxsTable::open(&dir.path)
    });
    match opened {
        Err(rbitcoin_store::error::StoreError::Corrupt(m)) => {
            assert!(m.contains("header_txs"), "{m}")
        }
        Err(other) => panic!("wrong refusal: {other}"),
        Ok(_) => panic!("open accepted a header_txs pair split across tiers"),
    }
}

/// Class A first on the fd tier: an fd-only `header_txs` pair is durable
/// when its put returns, so the creates it names are synced before it. A
/// failed Class A sync leaves no range naming them.
#[cfg(debug_assertions)]
#[test]
fn fd_header_ranges_sync_class_a_before_the_pair() {
    let dir = rbitcoin_store::testutil::TempDir::labeled("c-fd-class-a").unwrap();
    let write = rbitcoin_store::ClassCWrite::for_test();
    {
        let s = Store::create_tiny(&dir.path).unwrap();
        s.put_tx_full_batch_indexed(&[coinbase(1)], false).unwrap();
        s.put_header_ranges(&write, &[(Fk(1), Fk(1), 1)]).unwrap();
        s.flush_header_archive().unwrap();
    }
    let s = rbitcoin_store::array_table::with_class_c_inram_max_bytes(0, || {
        Store::open_tiny(&dir.path).unwrap()
    });
    assert_eq!(s.header_txs.first.l2_resident_bytes(), 0, "not fd-only");
    s.put_tx_full_batch_indexed(&[coinbase(2)], false).unwrap();
    rbitcoin_store::io_handle::arm_fail_sync(s.txs.txids.file.io_handle(), 1);
    assert!(
        s.put_header_ranges(&write, &[(Fk(2), Fk(2), 1)]).is_err(),
        "an fd pair was stored over an unsynced Class A"
    );
    assert_eq!(s.header_txs.get_range(Fk(2)).unwrap(), None);
}

/// A pair read already waiting when an fd pair write fails between its
/// columns checks the failed-write latch in the sample it returns, so it
/// never returns the new `first` beside the old `count`.
#[cfg(debug_assertions)]
#[test]
fn a_waiting_pair_read_sees_a_failed_fd_pair_write() {
    use rbitcoin_store::chain::HeaderTxsTable;
    use std::time::{Duration, Instant};
    let dir = rbitcoin_store::testutil::TempDir::labeled("c-fd-pair-wait").unwrap();
    let write = rbitcoin_store::ClassCWrite::for_test();
    {
        let t = HeaderTxsTable::create(&dir.path).unwrap();
        t.put_range(&write, Fk(1), Fk(1), 1).unwrap();
        t.flush().unwrap();
    }
    let t = rbitcoin_store::array_table::with_class_c_inram_max_bytes(0, || {
        HeaderTxsTable::open(&dir.path).unwrap()
    });
    rbitcoin_store::chain::fail_next_fd_write_before_live(&dir.path.join("header_txs_count.body"));
    std::thread::scope(|scope| {
        // The writer stops on the mark lock with its pair counter odd.
        let marks = rbitcoin_store::page_guard::hold_marks();
        let writer = scope.spawn(|| {
            let write = rbitcoin_store::ClassCWrite::for_test();
            t.put_range(&write, Fk(1), Fk(5), 3)
        });
        while !t.write_lock_held() {
            std::thread::yield_now();
        }
        t.watch_pair_reads();
        let reader = scope.spawn(|| t.get_range(Fk(1)));
        // The reader waits on the odd generation before the write fails.
        let start = Instant::now();
        while !t.pair_read_saw_odd() {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "the reader never saw the odd pair generation"
            );
            std::thread::yield_now();
        }
        drop(marks);
        assert!(writer.join().unwrap().is_err());
        match reader.join().unwrap() {
            Err(rbitcoin_store::error::StoreError::Rejected(_)) => {}
            other => panic!("a waiting read accepted a failed pair write: {other:?}"),
        }
    });
}
