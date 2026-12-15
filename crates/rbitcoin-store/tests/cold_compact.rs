use rbitcoin_primitives::{merkle_root_from_txids, Fk, Height, SCHEMA_VERSION};
use rbitcoin_store::cold_seg::{
    StemCompactOpts, COLD_SEG_TARGET_RAW_BYTES, DEFAULT_MIN_TAIL_RECLAIM_BYTES,
    DEFAULT_STEADY_MIN_SEG_RAW_BYTES, RECLAIMED_STUB_LEN,
};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::FILE_HEADER_LEN;
use rbitcoin_store::header_table::block_header_hash;
use rbitcoin_store::index_build_uring::{read_index_window, IndexHeight};
use rbitcoin_store::input::{Input, InputEdge};
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::tx_table::{InputRecord, OutputRecord, TxRecord};
use rbitcoin_store::txstat::{encode_ovf_blob, pack_cell, TxStat, TxStatRow, TXSTAT_BODY_HEADER};
use rbitcoin_store::{ClassCWrite, HeaderRecord, InputParent, Store, StoreLayout};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

fn noop_quiescent(f: &mut dyn FnMut() -> Result<(), StoreError>) -> Result<(), StoreError> {
    f()
}

fn make_tx(mark: u64, n_in: usize) -> TxRecord {
    let mut txid = [0u8; 32];
    txid[..8].copy_from_slice(&mark.to_le_bytes());
    txid[31] = 0xAA;
    TxRecord {
        txid,
        version: 2,
        locktime: 0,
        input_count: n_in as u32,
        output_count: 2,
    }
}

fn make_coinbase_input() -> InputRecord {
    InputRecord {
        prev_txid: [0u8; 32],
        parent: InputParent::Coinbase,
        sequence: u32::MAX,
        script_sig: vec![0x01, 0x00],
        witness: vec![],
    }
}

fn make_spend_input(parent: Fk, vout: u32) -> InputRecord {
    InputRecord {
        prev_txid: [0u8; 32],
        parent: InputParent::Prevout {
            create_fk: parent,
            vout,
        },
        sequence: 0xffff_fffe,
        script_sig: vec![],
        witness: vec![vec![0x30, 0x06], vec![0x02; 33]],
    }
}

struct AppendedBlock {
    hfk: Fk,
    hash: [u8; 32],
    first_fk: Fk,
    rows: Vec<(Fk, Vec<InputEdge>, TxStatRow)>,
}

fn append_test_block(
    store: &Store,
    height: u32,
    prev_hfk: Fk,
    prev_hash: [u8; 32],
    txs_per_block: usize,
    mark_counter: &mut u64,
) -> AppendedBlock {
    let base_fk = store.txs.count();
    let mut items = Vec::with_capacity(txs_per_block);
    let mut stats = Vec::with_capacity(txs_per_block);
    let mut expected = Vec::with_capacity(txs_per_block);
    let mut txids = Vec::with_capacity(txs_per_block);
    for i in 0..txs_per_block {
        *mark_counter += 1;
        let cur_fk = Fk(base_fk + 1 + i as u64);
        let (ins, edges, fee) = if i == 0 || base_fk == 0 {
            (
                vec![make_coinbase_input()],
                vec![InputEdge::coinbase()],
                0u64,
            )
        } else {
            let p1 = Fk((base_fk + 1 - ((i as u64 % base_fk.min(50)) + 1)).max(1));
            let p2 = Fk((base_fk + 1 - (((i as u64 * 3) % base_fk.min(50)) + 1)).max(1));
            let e = vec![
                InputEdge {
                    parent: p1,
                    vout: 0,
                },
                InputEdge {
                    parent: p1,
                    vout: 1,
                },
                InputEdge {
                    parent: p2,
                    vout: 0,
                },
            ];
            let ir = vec![
                make_spend_input(p1, 0),
                make_spend_input(p1, 1),
                make_spend_input(p2, 0),
            ];
            (ir, e, 150 + (i as u64 % 500))
        };
        let outs = vec![
            OutputRecord::unspent(
                50_000,
                vec![
                    0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                    20,
                ],
            ),
            OutputRecord::unspent(
                25_000,
                vec![
                    0x51, 0x20, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                    7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                ],
            ),
        ];
        let row = TxStatRow {
            fee_sat: fee,
            base: 180 + (i as u32 % 40),
            wit_extra: if i == 0 { 0 } else { 108 },
        };
        let rec = make_tx(*mark_counter, ins.len());
        txids.push(rec.txid);
        items.push((rec, ins, outs));
        stats.push(row);
        expected.push((cur_fk, edges, row));
    }
    let fks = store
        .txs
        .put_full_batch_indexed_with_txstat(&items, true, &stats)
        .expect("put batch");
    let merkle_root = merkle_root_from_txids(&txids);
    let version = 1;
    let timestamp = 1_700_000_000 + height;
    let bits = 0x207fffff;
    let nonce = height;
    let hash = block_header_hash(version, &prev_hash, &merkle_root, timestamp, bits, nonce);
    let hdr = HeaderRecord {
        prev_fk: prev_hfk,
        version,
        timestamp,
        bits,
        nonce,
        merkle_root,
        hash,
        size: 0,
        weight: 0,
    };
    let hfk = store.put_header(&hdr).expect("put header");
    let w = ClassCWrite::for_test();
    store
        .header_txs
        .put_range(&w, hfk, fks[0], txs_per_block as u32)
        .expect("put range");
    store
        .confirmed
        .set(&w, Height(height), hfk)
        .expect("confirmed set");
    store
        .height_fence
        .write()
        .unwrap()
        .extend(height, fks[0], txs_per_block as u32);
    AppendedBlock {
        hfk,
        hash,
        first_fk: fks[0],
        rows: expected,
    }
}

fn assert_txstat_reads_and_stamps(ts: &TxStat, rows: &[TxStatRow], total: u64) {
    for probe in [1u64, 2, 8_192, 8_193, 16_384, total, total + 1, total + 10] {
        let cell = ts.get_cell(Fk(probe)).expect("get_cell");
        if probe <= total {
            let (exp_cell, _) = pack_cell(&rows[(probe - 1) as usize]).expect("pack");
            assert_eq!(cell, exp_cell, "cell mismatch at fk {probe}");
        } else {
            assert_eq!(cell, [0u8; 8], "unstamped cell mismatch at fk {probe}");
        }
    }
    let straddle = ts
        .get_range(total - 5, total + 5, None)
        .expect("straddle range");
    assert_eq!(straddle.len(), 11);
    for (idx, got) in straddle.iter().enumerate() {
        let fk = total - 5 + idx as u64;
        if fk <= total {
            assert_eq!(*got, Some(rows[(fk - 1) as usize]));
        } else {
            assert_eq!(*got, None);
        }
    }
    ts.write_row(Fk(100), &rows[99])
        .expect("idempotent write_row on cold cell");
    let conflict = TxStatRow {
        fee_sat: 999_999,
        base: 250,
        wit_extra: 0,
    };
    assert!(matches!(
        ts.write_row(Fk(100), &conflict),
        Err(StoreError::Corrupt(_))
    ));
    ts.write_row(Fk(total + 1), &conflict)
        .expect("stamp hot unstamped cell");
    assert_eq!(
        ts.get_range(total + 1, total + 1, None).expect("hot read"),
        vec![Some(conflict)]
    );
}

#[test]
fn txstat_cold_compaction_reclaims_disk_reopens_and_guards_unstamped() {
    let dir = TempDir::new().expect("tempdir");
    let ts = TxStat::create(dir.path()).expect("create txstat");
    let total = 24_000u64;
    let mut rows = Vec::with_capacity(total as usize);
    for i in 1..=total {
        rows.push(TxStatRow {
            fee_sat: (i % 400) * 5,
            base: 140 + (i % 80) as u32,
            wit_extra: if i % 3 == 0 { 0 } else { 105 },
        });
    }
    ts.append_batch(0, &rows).expect("append stamped");
    // Append 10 unstamped rows via extend_or_truncate_to (all-zero [0u8; 8] cells).
    ts.extend_or_truncate_to(total + 10)
        .expect("extend unstamped");
    ts.flush().expect("flush");
    let raw_before = std::fs::metadata(TxStat::body_path(dir.path()))
        .expect("meta before")
        .len();

    let stop = AtomicBool::new(false);
    // Compact target past the unstamped boundary: must stop strictly before total + 1.
    let rep = ts
        .compact_through(
            StemCompactOpts {
                target_fk: total + 5,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 128 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact txstat");
    assert_eq!(rep.cold_end, total);
    assert!(rep.stopped_at_unstamped);
    assert!(rep.tail_swapped);
    assert!(rep.segments_written >= 1);
    assert_eq!(ts.cold_end(), total);

    // Gen-0 txstat.body must now be the 24 B reclaimed stub.
    let gen0_after = std::fs::metadata(TxStat::body_path(dir.path()))
        .expect("meta after")
        .len();
    assert_eq!(gen0_after, RECLAIMED_STUB_LEN as u64);
    assert!(
        rep.compressed_bytes_written < raw_before / 2,
        "expected strong txstat compression: comp={} raw_before={raw_before}",
        rep.compressed_bytes_written
    );

    // Verify cold, straddling, and hot-unstamped reads + stamp guards.
    assert_txstat_reads_and_stamps(&ts, &rows, total);
    let conflict = TxStatRow {
        fee_sat: 999_999,
        base: 250,
        wit_extra: 0,
    };

    // Reopen and verify persistence.
    drop(ts);
    let reopened = TxStat::open(dir.path()).expect("reopen txstat");
    assert_eq!(reopened.cold_end(), total);
    assert_eq!(reopened.count(), total + 10);
    assert_eq!(
        reopened.get_range(1, 5, None).expect("cold reopen"),
        rows[..5].iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        reopened
            .get_range(total + 1, total + 1, None)
            .expect("hot reopen"),
        vec![Some(conflict)]
    );

    // Truncating below cold_end rolls back cold segments cleanly and survives reopen.
    reopened
        .truncate_to_count(5_000)
        .expect("truncate below cold_end");
    assert_eq!(reopened.count(), 5_000);
    assert!(reopened.cold_end() <= 5_000);
    let check_after_trunc = reopened
        .get_range(4_995, 5_000, None)
        .expect("read after trunc");
    assert_eq!(
        check_after_trunc,
        rows[4_994..5_000]
            .iter()
            .copied()
            .map(Some)
            .collect::<Vec<_>>()
    );
    drop(reopened);
    let reopened2 = TxStat::open(dir.path()).expect("reopen after truncate");
    assert_eq!(reopened2.count(), 5_000);
    assert_eq!(
        reopened2
            .get_range(4_995, 5_000, None)
            .expect("read after reopen2"),
        rows[4_994..5_000]
            .iter()
            .copied()
            .map(Some)
            .collect::<Vec<_>>()
    );
}

#[test]
fn input_and_txstat_cold_compaction_reopens_and_feeds_index_build_uring() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_or_create_tiny(dir.path()).expect("create store");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    let mut block_meta = Vec::new();
    let mut ground_truth = Vec::new();
    let txs_per_block = 400usize;
    let total_blocks = 30u32;

    for h in 0..total_blocks {
        let blk = append_test_block(&store, h, prev, prev_hash, txs_per_block, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
        block_meta.push((h, blk.hfk, blk.first_fk, txs_per_block as u32));
        ground_truth.extend(blk.rows);
    }
    store.flush_class_c_tip().expect("flush tip");
    // Prime datadir_bytes_cache to verify invalidation after compaction.
    let bytes_before = store.datadir_bytes();

    let eligible = store.eligible_cold_end(10).expect("eligible cold end");
    // Blocks 0..=19 are buried (20 * 400 = 8,000 creates); blocks 20..=29 stay raw.
    assert_eq!(eligible, 20 * txs_per_block as u64);

    let stop = AtomicBool::new(false);
    let report = store
        .compact_cold_stems(10, 0, &stop)
        .expect("compact cold stems");
    assert_eq!(report.eligible_fk, eligible);
    assert_eq!(report.txstat.cold_end, eligible);
    assert_eq!(report.input.cold_end, eligible);
    assert!(report.txstat.tail_swapped);
    assert!(report.input.tail_swapped);

    // Cache must be invalidated and disk usage strictly smaller.
    assert!(store.datadir_bytes_cache.lock().unwrap().is_none());
    let bytes_after = store.datadir_bytes();
    assert!(
        bytes_after < bytes_before,
        "expected store bytes to shrink: before={bytes_before} after={bytes_after}"
    );

    // Append 3 more blocks onto the compacted tail (tip-follow path).
    for h in total_blocks..total_blocks + 3 {
        let blk = append_test_block(&store, h, prev, prev_hash, txs_per_block, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
        block_meta.push((h, blk.hfk, blk.first_fk, txs_per_block as u32));
        ground_truth.extend(blk.rows);
    }
    store.flush_class_c_tip().expect("flush after tip append");

    verify_compacted_store_reads(&store, eligible, &block_meta, &ground_truth);

    // Reopen Store and re-verify cold segments + index_build_uring!
    drop(store);
    let reopened = Store::open_tiny(dir.path()).expect("reopen store");
    assert_eq!(reopened.txs.txstat.cold_end(), eligible);
    assert_eq!(reopened.txs.input.cold_end(), eligible);
    verify_compacted_store_reads(&reopened, eligible, &block_meta, &ground_truth);
}

fn verify_compacted_store_reads(
    store: &Store,
    eligible: u64,
    block_meta: &[(u32, Fk, Fk, u32)],
    ground_truth: &[(Fk, Vec<InputEdge>, TxStatRow)],
) {
    for &(fk, ref exp_edges, exp_stat) in ground_truth.iter().step_by(37) {
        assert_eq!(
            store.input_edges(fk).expect("edges"),
            Some(exp_edges.clone())
        );
        assert_eq!(store.txstat_row(fk).expect("txstat"), Some(exp_stat));
    }
    let span = store
        .input_edges_span(eligible - 3, eligible + 3)
        .expect("straddling edges_span");
    assert_eq!(span.len(), 7);
    for (idx, got) in span.iter().enumerate() {
        let fk = eligible - 3 + idx as u64;
        assert_eq!(*got, Some(ground_truth[(fk - 1) as usize].1.clone()));
    }
    let index_heights = vec![
        IndexHeight {
            height: Height(1),
            header_fk: block_meta[1].1,
            first: block_meta[1].2,
            n: block_meta[1].3,
            tweaks: true,
        },
        IndexHeight {
            height: Height(19),
            header_fk: block_meta[19].1,
            first: block_meta[19].2,
            n: block_meta[19].3,
            tweaks: false,
        },
        IndexHeight {
            height: Height(20),
            header_fk: block_meta[20].1,
            first: block_meta[20].2,
            n: block_meta[20].3,
            tweaks: true,
        },
        IndexHeight {
            height: Height(31),
            header_fk: block_meta[31].1,
            first: block_meta[31].2,
            n: block_meta[31].3,
            tweaks: false,
        },
    ];
    let win = read_index_window(&store.txs, &index_heights).expect("read_index_window");
    assert_eq!(win.blocks.len(), index_heights.len());
    for (req, blk) in index_heights.iter().zip(&win.blocks) {
        assert_eq!(blk.height, req.height);
        assert_eq!(blk.header_fk, req.header_fk);
        assert_eq!(blk.txs.len(), req.n as usize);
        assert_eq!(blk.edges.len(), req.n as usize);
        for (ti, (tx, got_edges)) in blk.txs.iter().zip(&blk.edges).enumerate() {
            let want_fk = Fk(req.first.0 + ti as u64);
            assert_eq!(tx.fk, want_fk);
            let expected_edges = &ground_truth[(want_fk.0 - 1) as usize].1;
            assert_eq!(
                got_edges, expected_edges,
                "uring mismatch at fk {}",
                want_fk.0
            );
        }
    }
}

#[test]
fn schema_31_datadir_upgrades_to_32_on_open_and_compacts() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_or_create_tiny(dir.path()).expect("create");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    for h in 0..15u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 200, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
    }
    store.flush_class_c_tip().expect("flush");
    drop(store);

    // Rewrite meta schema version back to 31 (existing Schema 31 datadir).
    let meta_path = dir.path().join("meta");
    let mut meta = std::fs::read(&meta_path).expect("read meta");
    meta[4..6].copy_from_slice(&31u16.to_le_bytes());
    std::fs::write(&meta_path, &meta).expect("write v31 meta");

    // Reopen upgrades meta cleanly to 32 without wiping, and compaction works.
    let upgraded = Store::open_tiny(dir.path()).expect("upgrade v31 -> v32");
    let meta_after = std::fs::read(&meta_path).expect("read upgraded meta");
    assert_eq!(
        u16::from_le_bytes([meta_after[4], meta_after[5]]),
        SCHEMA_VERSION
    );
    assert_eq!(SCHEMA_VERSION, 32);
    let stop = AtomicBool::new(false);
    let rep = upgraded
        .compact_cold_stems(5, 0, &stop)
        .expect("compact upgraded store");
    assert_eq!(rep.eligible_fk, 10 * 200);
    assert_eq!(rep.input.cold_end, 10 * 200);
    assert_eq!(rep.txstat.cold_end, 10 * 200);
    drop(upgraded);

    // Future schema 33 must be refused.
    let mut future = std::fs::read(&meta_path).expect("read meta");
    future[4..6].copy_from_slice(&(SCHEMA_VERSION + 1).to_le_bytes());
    std::fs::write(&meta_path, &future).expect("write v33 meta");
    assert!(matches!(
        Store::open_tiny(dir.path()),
        Err(StoreError::BadSchema(33))
    ));
}

#[test]
fn cold_compaction_concurrent_reads_and_reclaims_stay_consistent() {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(Store::open_or_create_tiny(dir.path()).expect("create"));
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    let mut expected_edges = Vec::new();
    let mut expected_stats = Vec::new();
    for h in 0..25u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 100, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
        for (_, e, st) in blk.rows {
            expected_edges.push(e);
            expected_stats.push(st);
        }
    }
    store.flush_class_c_tip().expect("flush");

    let stop_readers = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(3));
    let reads_done = Arc::new(AtomicUsize::new(0));
    let exp_edges = Arc::new(expected_edges);
    let exp_stats = Arc::new(expected_stats);

    let mut handles = Vec::new();
    for tid in 0..2usize {
        let s = Arc::clone(&store);
        let sr = Arc::clone(&stop_readers);
        let bar = Arc::clone(&barrier);
        let rd = Arc::clone(&reads_done);
        let ee = Arc::clone(&exp_edges);
        let es = Arc::clone(&exp_stats);
        handles.push(std::thread::spawn(move || {
            bar.wait();
            let mut i = tid;
            while !sr.load(Ordering::Relaxed) {
                let fk = Fk((i % ee.len()) as u64 + 1);
                let got_e = s.input_edges(fk).expect("concurrent input_edges");
                assert_eq!(got_e, Some(ee[fk.0 as usize - 1].clone()));
                let got_s = s.txstat_row(fk).expect("concurrent txstat_row");
                assert_eq!(got_s, Some(es[fk.0 as usize - 1]));
                rd.fetch_add(1, Ordering::Relaxed);
                i = i.wrapping_add(7);
            }
        }));
    }

    barrier.wait();
    let stop_cmp = AtomicBool::new(false);
    // Run three progressive compaction passes (tail_gen 0 -> 1 -> 2 -> 3) while readers hammer.
    for depth in [15u32, 10, 5] {
        let rep = store
            .compact_cold_stems(depth, 0, &stop_cmp)
            .expect("progressive compact");
        assert!(rep.input.tail_swapped);
        assert!(rep.txstat.tail_swapped);
    }
    stop_readers.store(true, Ordering::Release);
    for h in handles {
        h.join().expect("reader thread clean");
    }
    assert!(reads_done.load(Ordering::Relaxed) > 0);

    // Every retired tail file must be gone on disk once readers drop snapshots.
    let input_cold = dir.path().join("input.cold");
    let tail_files: Vec<_> = std::fs::read_dir(&input_cold)
        .expect("read input.cold")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("tail."))
        .collect();
    assert_eq!(tail_files.len(), 1, "only active tail should remain");
    let _ = COLD_SEG_TARGET_RAW_BYTES;
}

#[test]
fn input_reopen_after_sub_threshold_compaction_with_tail_gen_gt_0() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_or_create_tiny(dir.path()).expect("create");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    let mut truth = Vec::new();
    for h in 0..30u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 100, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
        truth.extend(blk.rows);
    }
    store.flush_class_c_tip().expect("flush");
    let stop = AtomicBool::new(false);

    // Pass 1: force gen 0 -> gen 1 tail roll at fk = 1,500 (tail_first_fk = 1,501).
    let rep1 = store
        .compact_cold_stems_through(1_500, 0, 0, &stop)
        .expect("pass 1");
    assert_eq!(rep1.input.cold_end, 1_500);
    assert!(rep1.input.tail_swapped);

    // Pass 2: advance cold_end to 2,200 WITHOUT rolling the tail (reclaim < 64 MiB).
    let rep2 = store
        .compact_cold_stems_through(2_200, DEFAULT_MIN_TAIL_RECLAIM_BYTES, 0, &stop)
        .expect("pass 2");
    assert_eq!(rep2.input.cold_end, 2_200);
    assert!(!rep2.input.tail_swapped);
    assert!(rep2.input.segments_written >= 1);

    // Close and reopen: open_through must validate tail_raw_base_off against tail_first_fk - 1.
    drop(store);
    let reopened = Store::open_tiny(dir.path()).expect("reopen after sub-threshold compaction");
    assert_eq!(reopened.txs.input.cold_end(), 2_200);
    assert_eq!(reopened.txs.txstat.cold_end(), 2_200);
    for probe in [1u64, 1_500, 1_501, 1_850, 2_200, 2_201, 3_000] {
        assert_eq!(
            reopened.input_edges(Fk(probe)).expect("input_edges"),
            Some(truth[probe as usize - 1].1.clone()),
            "input mismatch at fk {probe}"
        );
        assert_eq!(
            reopened.txstat_row(Fk(probe)).expect("txstat_row"),
            Some(truth[probe as usize - 1].2),
            "txstat mismatch at fk {probe}"
        );
    }
}

#[test]
fn steady_state_min_seg_raw_bytes_accumulates_before_cutting_new_segment() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_or_create_tiny(dir.path()).expect("create");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    for h in 0..20u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 100, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
    }
    store.flush_class_c_tip().expect("flush");
    let stop = AtomicBool::new(false);

    // Gen-0 adoption ignores min_seg_raw_bytes and compacts initial buried history.
    let rep1 = store
        .compact_cold_stems_through(1_000, 0, DEFAULT_STEADY_MIN_SEG_RAW_BYTES, &stop)
        .expect("gen0 compact");
    assert_eq!(rep1.txstat.cold_end, 1_000);
    assert_eq!(rep1.input.cold_end, 1_000);
    assert!(rep1.txstat.tail_swapped);
    assert!(rep1.input.tail_swapped);

    // Steady state (tail_gen == 1): 2 new blocks (~1.6 KiB txstat, ~4 KiB input) are
    // well below 4 MiB, so no 1-block tiny segments are cut.
    for h in 20..22u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 100, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
    }
    store.flush_class_c_tip().expect("flush 2");
    let rep2 = store
        .compact_cold_stems_through(
            1_200,
            DEFAULT_MIN_TAIL_RECLAIM_BYTES,
            DEFAULT_STEADY_MIN_SEG_RAW_BYTES,
            &stop,
        )
        .expect("steady skip");
    assert_eq!(rep2.txstat.segments_written, 0);
    assert_eq!(rep2.input.segments_written, 0);
    assert_eq!(rep2.txstat.cold_end, 1_000);
    assert_eq!(rep2.input.cold_end, 1_000);

    // Once threshold is crossed (using small 512 B threshold), both cut segments.
    let rep3 = store
        .compact_cold_stems_through(1_200, DEFAULT_MIN_TAIL_RECLAIM_BYTES, 512, &stop)
        .expect("steady cut");
    assert!(rep3.txstat.segments_written >= 1);
    assert!(rep3.input.segments_written >= 1);
    assert_eq!(rep3.txstat.cold_end, 1_200);
    assert_eq!(rep3.input.cold_end, 1_200);
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn manifest_dir_sync_failure_latches_class_a_and_recovers_on_reopen() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_or_create_tiny(dir.path()).expect("create");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    let mut truth = Vec::new();
    for h in 0..20u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 80, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
        truth.extend(blk.rows);
    }
    store.flush_class_c_tip().expect("flush");
    let stop = AtomicBool::new(false);

    // First pass initializes txstat.cold + input.cold cleanly (tail_gen 0 -> 1).
    let init_rep = store
        .compact_cold_stems_through(800, 0, 0, &stop)
        .expect("initial compact");
    assert_eq!(init_rep.txstat.cold_end, 800);
    assert_eq!(init_rep.input.cold_end, 800);

    // Next compaction pass on txstat performs:
    //   dir sync #0: class_a.synced update (1200 > 800)
    //   dir sync #1: seg.000002.zst rename (outside quiescent)
    //   dir sync #2: segment-publish manifest rename (inside quiescent)
    //   dir sync #3: tail.000002.body rename (inside quiescent)
    //   dir sync #4: tail-swap manifest rename (inside quiescent, AFTER rename!)
    // Inject an EIO on dir sync #4 so the tail-swap manifest rename already
    // landed on disk (pointing at tail.000002.body) before returning Err.
    rbitcoin_store::io_handle::arm_fail_dir_sync_after(4, 1);
    let err = store
        .compact_cold_stems_through(1_200, 0, 0, &stop)
        .expect_err("tail-swap manifest dir sync failure must error");
    assert!(
        matches!(err, StoreError::Io { .. }),
        "expected Io error, got {err:?}"
    );
    // Disarm any leftover fault before checking disk state, latch, and reopen.
    rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(0);

    // Confirm disk manifest already moved to tail_gen == 2 while RAM returned Err.
    let m_bytes = std::fs::read(dir.path().join("txstat.cold/manifest")).expect("read manifest");
    let on_disk = rbitcoin_store::cold_seg::ColdManifest::decode(
        &m_bytes,
        rbitcoin_primitives::TableKind::TxStat,
    )
    .expect("decode manifest");
    assert_eq!(
        on_disk.tail_gen, 2,
        "test must inject EIO on the post-rename tail-swap manifest dir sync"
    );

    // Class A failure must now be latched: subsequent appends must refuse
    // instead of writing onto an out-of-date tail.
    let late_tx = make_tx(999_999, 1);
    let late_in = vec![make_coinbase_input()];
    let late_out = vec![
        OutputRecord::unspent(10_000, vec![0x51]),
        OutputRecord::unspent(5_000, vec![0x51]),
    ];
    let late_stat = TxStatRow {
        fee_sat: 0,
        base: 180,
        wit_extra: 0,
    };
    let append_err = store
        .txs
        .put_full_batch_indexed_with_txstat(&[(late_tx, late_in, late_out)], true, &[late_stat])
        .expect_err("latched Class A failure must refuse subsequent appends");
    assert!(
        matches!(append_err, StoreError::Io { .. })
            && append_err
                .to_string()
                .contains("earlier Class A write or sync failed"),
        "expected latched Class A error, got {append_err:?}"
    );

    // Reopen reads the committed disk manifest and serves every committed row cleanly.
    drop(store);
    let reopened = Store::open_tiny(dir.path()).expect("reopen recovers cleanly");
    assert_eq!(reopened.txs.txstat.cold_end(), 1_200);
    for &(fk, ref exp_e, exp_s) in truth.iter().step_by(23) {
        assert_eq!(
            reopened.input_edges(fk).expect("edges"),
            Some(exp_e.clone())
        );
        assert_eq!(reopened.txstat_row(fk).expect("stat"), Some(exp_s));
    }
}

#[test]
fn txstat_overlapping_lazy_stamp_not_lost_on_tail_swap() {
    let dir = TempDir::new().expect("tempdir");
    let ts = Arc::new(TxStat::create(dir.path()).expect("create txstat"));
    let stamped_prefix = 12_000u64;
    let hot_unstamped = 400u64;
    let mut prefix_rows = Vec::with_capacity(stamped_prefix as usize);
    for i in 1..=stamped_prefix {
        prefix_rows.push(TxStatRow {
            fee_sat: (i % 300) * 3,
            base: 150 + (i % 50) as u32,
            wit_extra: 80,
        });
    }
    ts.append_batch(0, &prefix_rows).expect("append prefix");
    ts.extend_or_truncate_to(stamped_prefix + hot_unstamped)
        .expect("append unstamped tail");
    ts.flush().expect("flush");

    let hot_expected: Vec<TxStatRow> = (1..=hot_unstamped)
        .map(|i| TxStatRow {
            fee_sat: 1_000 + i * 7,
            base: 220 + (i % 30) as u32,
            wit_extra: 120,
        })
        .collect();

    let bar = Arc::new(Barrier::new(2));
    let ts_writer = Arc::clone(&ts);
    let bar_w = Arc::clone(&bar);
    let expected_w = hot_expected.clone();
    let stamper = std::thread::spawn(move || {
        bar_w.wait();
        for (idx, row) in expected_w.iter().enumerate() {
            let fk = Fk(stamped_prefix + 1 + idx as u64);
            ts_writer.write_row(fk, row).expect("concurrent write_row");
        }
    });

    bar.wait();
    let stop = AtomicBool::new(false);
    // Run progressive tail swaps while the stamper thread writes into the hot tail,
    // then finish the final pass after joining so slow syncs cannot starve retries.
    let mut swaps = 0usize;
    for target in [3_000u64, 6_000, 9_000] {
        let rep = ts
            .compact_through(
                StemCompactOpts {
                    target_fk: target,
                    min_reclaim_bytes: 0,
                    min_seg_raw_bytes: 0,
                    max_seg_raw_bytes: 64 * 1024,
                    stop: &stop,
                    on_reclaim: None,
                    before_first_write: None,
                },
                noop_quiescent,
            )
            .expect("compact during concurrent stamps");
        if rep.tail_swapped {
            swaps += 1;
        }
    }
    stamper.join().expect("stamper clean");
    let final_rep = ts
        .compact_through(
            StemCompactOpts {
                target_fk: stamped_prefix,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("final compact after stamper");
    if final_rep.tail_swapped {
        swaps += 1;
    }
    assert_eq!(ts.cold_end(), stamped_prefix);
    assert!(swaps >= 1, "expected at least one tail swap");
    assert_eq!(
        std::fs::metadata(TxStat::body_path(dir.path()))
            .expect("gen0 meta")
            .len(),
        RECLAIMED_STUB_LEN as u64
    );

    // Every stamped hot row must have survived every tail swap in RAM and on disk!
    for (idx, expected_row) in hot_expected.iter().enumerate() {
        let fk = stamped_prefix + 1 + idx as u64;
        assert_eq!(
            ts.get_range(fk, fk, None).expect("read stamped hot"),
            vec![Some(*expected_row)],
            "lost stamped row at fk {fk}"
        );
    }
    drop(ts);
    let reopened = TxStat::open(dir.path()).expect("reopen txstat");
    for (idx, expected_row) in hot_expected.iter().enumerate() {
        let fk = stamped_prefix + 1 + idx as u64;
        assert_eq!(
            reopened
                .get_range(fk, fk, None)
                .expect("reopen stamped hot"),
            vec![Some(*expected_row)],
            "lost stamped row after reopen at fk {fk}"
        );
    }
}

#[test]
fn index_build_uring_reads_block_straddling_cold_end() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_or_create_tiny(dir.path()).expect("create");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    let mut blocks = Vec::new();
    let mut truth = Vec::new();
    let txs_per_block = 100usize;
    for h in 0..10u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, txs_per_block, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
        blocks.push((h, blk.hfk, blk.first_fk, txs_per_block as u32));
        truth.extend(blk.rows);
    }
    store.flush_class_c_tip().expect("flush");
    let stop = AtomicBool::new(false);

    // Compact through fk = 550: block 5 (fk 501..=600) straddles cold_end!
    let rep = store
        .compact_cold_stems_through(550, 0, 0, &stop)
        .expect("mid-block compact");
    assert_eq!(rep.input.cold_end, 550);
    assert!(rep.input.tail_swapped);

    let heights = vec![
        IndexHeight {
            height: Height(2),
            header_fk: blocks[2].1,
            first: blocks[2].2,
            n: blocks[2].3,
            tweaks: true,
        },
        IndexHeight {
            height: Height(5),
            header_fk: blocks[5].1,
            first: blocks[5].2,
            n: blocks[5].3,
            tweaks: true,
        },
        IndexHeight {
            height: Height(8),
            header_fk: blocks[8].1,
            first: blocks[8].2,
            n: blocks[8].3,
            tweaks: false,
        },
    ];
    let check_window = |s: &Store| {
        let win = read_index_window(&s.txs, &heights).expect("read_index_window straddling");
        assert_eq!(win.blocks.len(), heights.len());
        for (req, blk) in heights.iter().zip(&win.blocks) {
            assert_eq!(blk.height, req.height);
            assert_eq!(blk.header_fk, req.header_fk);
            assert_eq!(blk.txs.len(), req.n as usize);
            assert_eq!(blk.edges.len(), req.n as usize);
            for (ti, (tx, got_edges)) in blk.txs.iter().zip(&blk.edges).enumerate() {
                let want_fk = Fk(req.first.0 + ti as u64);
                assert_eq!(tx.fk, want_fk);
                let exp = &truth[(want_fk.0 - 1) as usize].1;
                assert_eq!(
                    got_edges, exp,
                    "straddling uring mismatch at fk {}",
                    want_fk.0
                );
            }
        }
    };
    check_window(&store);
    drop(store);
    let reopened = Store::open_tiny(dir.path()).expect("reopen straddling");
    // Freshly reopened store has an empty frame cache, exercising uncached cold
    // and straddling reads through the native completion session (io_uring / IOCP).
    check_window(&reopened);
}

#[test]
fn split_cold_datadir_compacts_reopens_and_blocks_missing_meta_wipe() {
    let hot_dir = TempDir::new().expect("hot tempdir");
    let cold_dir = TempDir::new().expect("cold tempdir");
    let layout = StoreLayout {
        cold_dir: Some(cold_dir.path().to_path_buf()),
        ..StoreLayout::tiny(hot_dir.path())
    };
    let store = Store::open_or_create_layout(layout.clone()).expect("create split store");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    let mut truth = Vec::new();
    for h in 0..20u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 100, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
        truth.extend(blk.rows);
    }
    store.flush_class_c_tip().expect("flush split");

    let stop = AtomicBool::new(false);
    let rep = store
        .compact_cold_stems(10, 0, &stop)
        .expect("compact split store");
    assert_eq!(rep.eligible_fk, 1_000);
    assert_eq!(rep.txstat.cold_end, 1_000);
    assert_eq!(rep.input.cold_end, 1_000);
    assert!(cold_dir.path().join("txstat.cold/manifest").is_file());
    assert!(cold_dir.path().join("input.cold/manifest").is_file());

    // Append 2 more blocks onto the compacted split tails (exercises write-probe on --datadir-cold).
    for h in 20..22u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 100, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
        truth.extend(blk.rows);
    }
    store.flush_class_c_tip().expect("flush split tip");
    drop(store);

    let reopened = Store::open_layout(layout.clone()).expect("reopen split store");
    assert_eq!(reopened.txs.txstat.cold_end(), 1_000);
    assert_eq!(reopened.txs.input.cold_end(), 1_000);
    for &(fk, ref exp_e, exp_s) in truth.iter().step_by(31) {
        assert_eq!(
            reopened.input_edges(fk).expect("split edges"),
            Some(exp_e.clone())
        );
        assert_eq!(reopened.txstat_row(fk).expect("split stat"), Some(exp_s));
    }
    drop(reopened);

    // Delete meta AND wipe hot/cold raw body files so ONLY split cold_dir/input.cold holds payload.
    std::fs::remove_file(hot_dir.path().join("meta")).expect("rm meta");
    for name in [
        "txid.body",
        "txout.body",
        "header.body",
        "confirmed.body",
        "spent.body",
    ] {
        let _ = std::fs::remove_file(hot_dir.path().join(name));
    }
    let _ = std::fs::remove_dir_all(cold_dir.path().join("txstat.cold"));
    for name in ["seqsigwit.body", "input.body", "txstat.body"] {
        let _ = std::fs::remove_file(cold_dir.path().join(name));
    }
    // open_or_create_layout must see cold_dir/input.cold payload, refuse to wipe, and leave it intact!
    assert!(Store::open_or_create_layout(layout.clone()).is_err());
    assert!(
        cold_dir.path().join("input.cold/manifest").is_file(),
        "split input.cold must never be wiped when meta is missing"
    );

    // Replacing cold_dir/input.cold with a dangling symlink (e.g. unmounted volume)
    // must ALSO refuse to wipe any remaining split-store children!
    #[cfg(unix)]
    {
        let input_cold = cold_dir.path().join("input.cold");
        let keep_marker = hot_dir.path().join("sentinel.keep");
        std::fs::write(&keep_marker, b"keep").expect("sentinel");
        std::fs::remove_dir_all(&input_cold).expect("rm input.cold");
        std::os::unix::fs::symlink(cold_dir.path().join("unmounted-vol"), &input_cold)
            .expect("dangling input.cold symlink");
        assert!(Store::open_or_create_layout(layout).is_err());
        assert!(
            keep_marker.is_file(),
            "dangling cold catalog symlink must not wipe store"
        );
    }
}

#[test]
fn input_truncate_below_cold_end_and_partial_input_cold_refusal() {
    let dir = TempDir::new().expect("tempdir");
    let inp = Input::create(dir.path()).expect("create input");
    let mut rows = Vec::with_capacity(6_000);
    for i in 1..=6_000u64 {
        let row = if i == 1 || i % 100 == 0 {
            vec![InputEdge::coinbase()]
        } else {
            vec![
                InputEdge {
                    parent: Fk(i - 1),
                    vout: 0,
                },
                InputEdge {
                    parent: Fk((i / 2).max(1)),
                    vout: 1,
                },
            ]
        };
        rows.push(row);
    }
    inp.append(&rows).expect("append input");
    inp.flush().expect("flush input");

    let stop = AtomicBool::new(false);
    let rep = inp
        .compact_through(
            StemCompactOpts {
                target_fk: 5_500,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact input");
    assert_eq!(rep.cold_end, 5_500);
    assert!(rep.segments_written >= 2);

    // Truncate strictly below cold_end: drops affected cold segments and reopens cleanly.
    inp.truncate_to_count(4_500)
        .expect("truncate below cold_end");
    assert_eq!(inp.count(), 4_500);
    assert!(inp.cold_end() <= 4_500);
    for probe in [1u64, 2_000, 4_499, 4_500] {
        assert_eq!(
            inp.edges(Fk(probe)).expect("edges after trunc"),
            Some(rows[probe as usize - 1].clone())
        );
    }
    drop(inp);
    let reopened = Input::open_through(dir.path(), Some(4_500)).expect("reopen truncated input");
    assert_eq!(reopened.count(), 4_500);
    for probe in [1u64, 2_000, 4_499, 4_500] {
        assert_eq!(
            reopened.edges(Fk(probe)).expect("edges after reopen"),
            Some(rows[probe as usize - 1].clone())
        );
    }
    drop(reopened);

    // Partial input stems check on Store: leftover input.cold without input.loc must refuse.
    let sdir = TempDir::new().expect("store tempdir");
    let store = Store::open_or_create_tiny(sdir.path()).expect("create store");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    for h in 0..12u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 50, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
    }
    store.flush_class_c_tip().expect("flush");
    store
        .compact_cold_stems(5, 0, &stop)
        .expect("compact before partial test");
    drop(store);
    for name in ["input.loc", "input.off", "input.body"] {
        std::fs::remove_file(sdir.path().join(name)).expect("rm input stem");
    }
    assert!(matches!(
        Store::open_tiny(sdir.path()),
        Err(StoreError::Corrupt("invariant: input stems partial"))
    ));
}

#[test]
fn txstat_write_block_rows_overflow_across_cold_and_straddling_blocks() {
    let dir = TempDir::new().expect("tempdir");
    let ts = TxStat::create(dir.path()).expect("create txstat");
    // Build 300 rows where rows 50 (all-cold), 210 (cold half of straddling),
    // and 270 (hot half of straddling) have large fees requiring overflow blobs.
    let mut rows = Vec::with_capacity(300);
    for i in 1..=300u64 {
        let is_ovf = i == 50 || i == 210 || i == 270;
        let fee_sat = if is_ovf { 1u64 << 42 } else { 100 + i };
        rows.push(TxStatRow {
            fee_sat,
            base: 200,
            wit_extra: if is_ovf { 1 << 22 } else { 50 },
        });
    }
    // Append rows 1..=250 stamped, rows 251..=300 unstamped.
    let tails = ts.append_batch(0, &rows[..250]).expect("append prefix");
    ts.put_overflows_for_headers(&[(Fk(1), Fk(1), 200), (Fk(2), Fk(201), 100)], &tails)
        .expect("put header 1 and 2 overflows");
    ts.extend_or_truncate_to(300).expect("extend hot");
    ts.flush().expect("flush");

    let stop = AtomicBool::new(false);
    // Compact through fk = 250: header 1 (1..=200) is all-cold, header 2 (201..=300) straddles!
    let rep = ts
        .compact_through(
            StemCompactOpts {
                target_fk: 250,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact");
    assert_eq!(rep.cold_end, 250);

    // 1. All-cold block write_block_rows: idempotent match succeeds; cell mismatch refuses.
    ts.write_block_rows(Fk(1), 1, &rows[..200])
        .expect("idempotent all-cold write_block_rows");
    let mut bad_cold = rows[..200].to_vec();
    bad_cold[10].fee_sat += 1;
    assert!(matches!(
        ts.write_block_rows(Fk(1), 1, &bad_cold),
        Err(StoreError::Corrupt(_))
    ));

    // 2. Overflow-only mutation on cold row 50 (identical 8-byte cell, different wit_extra)
    // must be refused instead of overwriting txstat.ovf.
    let mut bad_cold_ovf = rows[..200].to_vec();
    bad_cold_ovf[49].wit_extra += 1;
    assert_eq!(
        pack_cell(&rows[49]).expect("orig cell").0,
        pack_cell(&bad_cold_ovf[49]).expect("mut cell").0,
        "mutation must preserve first 8 cell bytes to exercise overflow guard"
    );
    assert!(matches!(
        ts.write_block_rows(Fk(1), 1, &bad_cold_ovf),
        Err(StoreError::Corrupt(
            "txstat overwrite of compacted overflow"
        ))
    ));

    // 3. Overflow-only mutation on cold row 210 in straddling block 2 must also refuse.
    let mut bad_straddle_ovf = rows[200..300].to_vec();
    bad_straddle_ovf[9].wit_extra += 1;
    assert_eq!(
        pack_cell(&rows[209]).expect("orig cell").0,
        pack_cell(&bad_straddle_ovf[9]).expect("mut cell").0
    );
    assert!(matches!(
        ts.write_block_rows(Fk(2), 201, &bad_straddle_ovf),
        Err(StoreError::Corrupt(
            "txstat overwrite of compacted overflow"
        ))
    ));

    // 4. Repair of a missing OR undecodable-framed overflow blob for a cold
    // block AND a straddling block still works cleanly.
    ts.put_header_blob(Fk(1), &[]).expect("clear header 1 ovf");
    ts.write_block_rows(Fk(1), 1, &rows[..200])
        .expect("repair missing overflow blob for cold block");

    let undecodable_cold = encode_ovf_blob(&[(49u16, vec![0x80u8])]).expect("encode bad ovf");
    ts.put_header_blob(Fk(1), &undecodable_cold)
        .expect("plant undecodable cold ovf");
    ts.write_block_rows(Fk(1), 1, &rows[..200])
        .expect("repair undecodable overflow blob for cold block");

    let undecodable_straddle =
        encode_ovf_blob(&[(9u16, vec![0x80u8])]).expect("encode bad straddle ovf");
    ts.put_header_blob(Fk(2), &undecodable_straddle)
        .expect("plant undecodable straddle ovf");

    // 5. Valid straddling block write_block_rows repairs cold undecodable ovf + updates hot half.
    ts.write_block_rows(Fk(2), 201, &rows[200..300])
        .expect("straddling write_block_rows");
    let ovf2 = ts.header_blob_or_empty(Fk(2)).expect("ovf2");
    let got_straddle = ts
        .get_range(201, 300, Some(&ovf2))
        .expect("read straddling block");
    assert_eq!(
        got_straddle,
        rows[200..300].iter().copied().map(Some).collect::<Vec<_>>()
    );
    drop(ts);
    let reopened = TxStat::open(dir.path()).expect("reopen");
    let ovf1 = reopened.header_blob_or_empty(Fk(1)).expect("ovf1");
    let ovf2_re = reopened.header_blob_or_empty(Fk(2)).expect("ovf2 reopen");
    assert_eq!(
        reopened
            .get_range(1, 200, Some(&ovf1))
            .expect("reopen cold"),
        rows[..200].iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        reopened
            .get_range(201, 300, Some(&ovf2_re))
            .expect("reopen straddle"),
        rows[200..300].iter().copied().map(Some).collect::<Vec<_>>()
    );
}

#[test]
fn reopen_reclaims_leftover_populated_gen0_body_when_tail_gen_gt_0() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_or_create_tiny(dir.path()).expect("create");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    let mut truth = Vec::new();
    for h in 0..16u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 80, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
        truth.extend(blk.rows);
    }
    store.flush_class_c_tip().expect("flush");
    let stop = AtomicBool::new(false);
    let rep = store.compact_cold_stems(6, 0, &stop).expect("compact");
    assert!(rep.txstat.tail_swapped);
    assert!(rep.input.tail_swapped);
    drop(store);

    // Simulate crash right after manifest publish (before gen-0 body shrink landed):
    // pad both gen-0 body files with extra bytes past their bare header.
    let txstat_gen0 = dir.path().join("txstat.body");
    let input_gen0 = dir.path().join("input.body");
    let mut ts_bytes = std::fs::read(&txstat_gen0).expect("read txstat gen0");
    ts_bytes.resize(4096, 0xAB);
    std::fs::write(&txstat_gen0, &ts_bytes).expect("pad txstat gen0");
    let mut in_bytes = std::fs::read(&input_gen0).expect("read input gen0");
    in_bytes.resize(4096, 0xCD);
    std::fs::write(&input_gen0, &in_bytes).expect("pad input gen0");

    // Reopen must automatically shrink both leftover gen-0 bodies back to reclaimed stubs.
    let reopened = Store::open_tiny(dir.path()).expect("reopen reclaims gen0");
    assert_eq!(
        std::fs::metadata(&txstat_gen0).expect("ts meta").len(),
        RECLAIMED_STUB_LEN as u64
    );
    assert_eq!(
        std::fs::metadata(&input_gen0).expect("in meta").len(),
        RECLAIMED_STUB_LEN as u64
    );
    for &(fk, ref exp_e, exp_s) in truth.iter().step_by(29) {
        assert_eq!(
            reopened.input_edges(fk).expect("edges"),
            Some(exp_e.clone())
        );
        assert_eq!(reopened.txstat_row(fk).expect("stat"), Some(exp_s));
    }
}

fn assert_loc_off_unchanged(
    loc_path: &std::path::Path,
    off_path: &std::path::Path,
    loc_before: &[u8],
    off_before: &[u8],
) {
    assert_eq!(std::fs::read(loc_path).expect("loc"), loc_before);
    assert_eq!(std::fs::read(off_path).expect("off"), off_before);
}

#[test]
fn inaccessible_cold_dir_fails_open_and_preserves_input_loc_lengths() {
    let dir = TempDir::new().expect("tempdir");
    let inp = Input::create(dir.path()).expect("create input");
    // 1,500 rows (> LOC_WINDOW = 1,024) so input.off carries a populated checkpoint!
    let mut rows = Vec::with_capacity(1_500);
    for i in 1..=1_500u64 {
        rows.push(if i == 1 {
            vec![InputEdge::coinbase()]
        } else {
            vec![InputEdge {
                parent: Fk(i - 1),
                vout: 0,
            }]
        });
    }
    inp.append(&rows).expect("append input");
    inp.flush().expect("flush input");
    let stop = AtomicBool::new(false);
    let rep = inp
        .compact_through(
            StemCompactOpts {
                target_fk: 1_200,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact input");
    assert!(rep.tail_swapped);
    drop(inp);

    let loc_path = dir.path().join("input.loc");
    let off_path = dir.path().join("input.off");
    let loc_bytes_before = std::fs::read(&loc_path).expect("read loc");
    let off_bytes_before = std::fs::read(&off_path).expect("read off");
    // Verify persisted logical_len == 24 (16 B header + 1 checkpoint) and first checkpoint == 8_208.
    let off_logical_len = u64::from_le_bytes(off_bytes_before[8..16].try_into().unwrap());
    let first_cp = u64::from_le_bytes(off_bytes_before[16..24].try_into().unwrap());
    assert_eq!(off_logical_len, 24, "expected 1 persisted checkpoint slot");
    assert_eq!(
        first_cp,
        FILE_HEADER_LEN as u64 + 1_024 * 8,
        "expected first checkpoint offset 8,208"
    );

    // Case 1 (works on all platforms including root): replace input.cold with a regular file
    // so `read_dir` fails with ENOTDIR instead of silently falling back to empty.
    let cold_dir = dir.path().join("input.cold");
    let cold_bak = dir.path().join("input.cold.bak");
    std::fs::rename(&cold_dir, &cold_bak).expect("stash input.cold");
    std::fs::write(&cold_dir, b"not-a-dir").expect("plant non-dir file");
    let Err(err) = Input::open_through(dir.path(), None) else {
        panic!("ENOTDIR must fail open");
    };
    assert!(matches!(err, StoreError::Io { .. }), "got {err:?}");
    assert_loc_off_unchanged(&loc_path, &off_path, &loc_bytes_before, &off_bytes_before);
    std::fs::remove_file(&cold_dir).expect("rm planted file");
    std::fs::rename(&cold_bak, &cold_dir).expect("restore input.cold");

    // Case 2 (Unix): dangling symlink at input.cold must fail open instead of truncating.
    #[cfg(unix)]
    {
        std::fs::rename(&cold_dir, &cold_bak).expect("stash input.cold for symlink");
        std::os::unix::fs::symlink(dir.path().join("does-not-exist"), &cold_dir)
            .expect("create dangling symlink");
        let sym_res = Input::open_through(dir.path(), None);
        std::fs::remove_file(&cold_dir).expect("rm dangling symlink");
        std::fs::rename(&cold_bak, &cold_dir).expect("restore input.cold");
        assert!(matches!(sym_res, Err(StoreError::Io { .. })));
        assert_loc_off_unchanged(&loc_path, &off_path, &loc_bytes_before, &off_bytes_before);
    }

    // Case 3 (absent cold dir): moving input.cold aside leaves the reclaimed gen-0
    // stub; BOTH open_through(Some(1_500)) AND standalone Input::open must refuse
    // without modifying input.loc / input.off, and restoring input.cold recovers cleanly.
    std::fs::rename(&cold_dir, &cold_bak).expect("move input.cold aside");
    let absent_named = Input::open_through(dir.path(), Some(1_500));
    let absent_standalone = Input::open(dir.path());
    std::fs::rename(&cold_bak, &cold_dir).expect("restore moved input.cold");
    assert!(matches!(absent_named, Err(StoreError::Corrupt(_))));
    assert!(matches!(absent_standalone, Err(StoreError::Corrupt(_))));
    assert_loc_off_unchanged(&loc_path, &off_path, &loc_bytes_before, &off_bytes_before);

    // Case 4 (Unix): probe mode-000 enforcement on a disposable dir rather than
    // inspecting USER (containers may run as root with USER unset).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let probe_dir = dir.path().join("perm_probe");
        let probe_child = probe_dir.join("probe");
        std::fs::create_dir(&probe_dir).expect("mkdir probe");
        std::fs::write(&probe_child, b"x").expect("write probe");
        std::fs::set_permissions(&probe_dir, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000 probe");
        let denies_list = matches!(
            std::fs::read_dir(&probe_dir),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
        );
        let denies_lookup = matches!(
            std::fs::symlink_metadata(&probe_child),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
        );
        std::fs::set_permissions(&probe_dir, std::fs::Permissions::from_mode(0o755))
            .expect("restore probe 755");
        std::fs::remove_dir_all(&probe_dir).expect("rm probe");
        if denies_list {
            if denies_lookup {
                std::fs::set_permissions(&cold_dir, std::fs::Permissions::from_mode(0o000))
                    .expect("chmod 000");
                let perm_res = Input::open_through(dir.path(), None);
                std::fs::set_permissions(&cold_dir, std::fs::Permissions::from_mode(0o755))
                    .expect("restore 755");
                assert!(matches!(perm_res, Err(StoreError::Io { .. })));
                assert_loc_off_unchanged(
                    &loc_path,
                    &off_path,
                    &loc_bytes_before,
                    &off_bytes_before,
                );
            }
        }
    }

    // Restored store opens cleanly with all 1,500 rows intact.
    let reopened = Input::open_through(dir.path(), Some(1_500)).expect("reopen restored input");
    assert_eq!(reopened.count(), 1_500);
    assert_eq!(reopened.edges(Fk(1)).expect("fk 1"), Some(rows[0].clone()));
    assert_eq!(
        reopened.edges(Fk(1_500)).expect("fk 1500"),
        Some(rows[1_499].clone())
    );
}

fn assert_truncated_tails_preserve_gen0(
    dir: &std::path::Path,
    in_gen0: &std::path::Path,
    ts_gen0: &std::path::Path,
    in_loc_len_before: u64,
) {
    let in_tail = dir.join("input.cold/tail.000001.body");
    let in_tail_bak = dir.join("input.cold/tail.000001.bak");
    std::fs::rename(&in_tail, &in_tail_bak).expect("hide input tail");
    assert!(Input::open_through(dir, Some(600)).is_err());
    assert_eq!(std::fs::metadata(in_gen0).expect("in meta").len(), 4096);
    std::fs::rename(&in_tail_bak, &in_tail).expect("restore input tail");

    let in_tail_orig = std::fs::read(&in_tail).expect("read in tail");
    std::fs::write(&in_tail, &in_tail_orig[..FILE_HEADER_LEN]).expect("truncate in tail");
    assert!(Input::open_through(dir, Some(600)).is_err());
    assert!(Input::open_through(dir, None).is_err());
    assert_eq!(std::fs::metadata(in_gen0).expect("in meta").len(), 4096);
    assert_eq!(
        std::fs::metadata(dir.join("input.loc"))
            .expect("loc meta")
            .len(),
        in_loc_len_before
    );
    std::fs::write(&in_tail, &in_tail_orig).expect("restore in tail");

    let ts_tail = dir.join("txstat.cold/tail.000001.body");
    let ts_tail_bak = dir.join("txstat.cold/tail.000001.bak");
    std::fs::rename(&ts_tail, &ts_tail_bak).expect("hide txstat tail");
    assert!(TxStat::open_through(dir, Some(600)).is_err());
    assert_eq!(std::fs::metadata(ts_gen0).expect("ts meta").len(), 4096);
    std::fs::rename(&ts_tail_bak, &ts_tail).expect("restore txstat tail");

    let ts_tail_orig = std::fs::read(&ts_tail).expect("read ts tail");
    for &(trunc_len, req) in &[
        (FILE_HEADER_LEN, None),
        (TXSTAT_BODY_HEADER as usize + 3, None),
        (TXSTAT_BODY_HEADER as usize, Some(600)),
    ] {
        std::fs::write(&ts_tail, &ts_tail_orig[..trunc_len]).expect("truncate ts tail");
        assert!(
            TxStat::open_through(dir, req).is_err(),
            "expected txstat open_through(len={trunc_len}, req={req:?}) to refuse"
        );
        assert_eq!(
            std::fs::metadata(ts_gen0).expect("ts meta").len(),
            4096,
            "gen-0 txstat.body must stay intact on truncated replacement tail"
        );
    }
    std::fs::write(&ts_tail, &ts_tail_orig).expect("restore ts tail");
}

#[test]
fn reopen_syncs_manifest_dir_and_validates_tail_before_reclaiming_gen0() {
    let dir = TempDir::new().expect("tempdir");
    let inp = Input::create(dir.path()).expect("create input");
    let ts = TxStat::create(dir.path()).expect("create txstat");
    let mut in_rows = Vec::with_capacity(600);
    let mut ts_rows = Vec::with_capacity(600);
    for i in 1..=600u64 {
        in_rows.push(if i == 1 {
            vec![InputEdge::coinbase()]
        } else {
            vec![InputEdge {
                parent: Fk(i - 1),
                vout: 0,
            }]
        });
        ts_rows.push(TxStatRow {
            fee_sat: i * 10,
            base: 180,
            wit_extra: 50,
        });
    }
    inp.append(&in_rows).expect("append input");
    inp.flush().expect("flush input");
    ts.append_batch(0, &ts_rows).expect("append txstat");
    ts.flush().expect("flush txstat");

    let stop = AtomicBool::new(false);
    let in_rep = inp
        .compact_through(
            StemCompactOpts {
                target_fk: 400,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact input");
    let ts_rep = ts
        .compact_through(
            StemCompactOpts {
                target_fk: 400,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact txstat");
    assert!(in_rep.tail_swapped);
    assert!(ts_rep.tail_swapped);
    drop(inp);
    drop(ts);

    // Simulate crash right after first tail-swap manifest rename (gen-0 bodies still populated).
    let in_gen0 = dir.path().join("input.body");
    let ts_gen0 = dir.path().join("txstat.body");
    let mut in_b = std::fs::read(&in_gen0).expect("read in gen0");
    in_b.resize(4096, 0x11);
    std::fs::write(&in_gen0, &in_b).expect("pad in gen0");
    let mut ts_b = std::fs::read(&ts_gen0).expect("read ts gen0");
    ts_b.resize(4096, 0x22);
    std::fs::write(&ts_gen0, &ts_b).expect("pad ts gen0");

    // 1. Missing or truncated replacement tails must fail open WITHOUT stripping
    // gen-0 bodies or truncating input.loc.
    let in_loc_len_before = std::fs::metadata(dir.path().join("input.loc"))
        .expect("loc meta")
        .len();
    assert_truncated_tails_preserve_gen0(dir.path(), &in_gen0, &ts_gen0, in_loc_len_before);

    // 2. Directory-sync failure during reopen must fail BEFORE stripping gen-0 bodies.
    #[cfg(all(unix, debug_assertions))]
    {
        rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
        let in_res = Input::open_through(dir.path(), None);
        rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(0);
        assert!(matches!(in_res, Err(StoreError::Io { .. })));
        assert_eq!(
            std::fs::metadata(&in_gen0).expect("in meta").len(),
            4096,
            "gen-0 input.body must remain intact when manifest dir sync fails"
        );

        rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
        let ts_res = TxStat::open(dir.path());
        rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(0);
        assert!(matches!(ts_res, Err(StoreError::Io { .. })));
        assert_eq!(
            std::fs::metadata(&ts_gen0).expect("ts meta").len(),
            4096,
            "gen-0 txstat.body must remain intact when manifest dir sync fails"
        );
    }

    // 3. Clean reopen syncs manifest dir, reclaims both gen-0 bodies, and serves all rows.
    let in_ok = Input::open_through(dir.path(), None).expect("reopen input");
    let ts_ok = TxStat::open(dir.path()).expect("reopen txstat");
    assert_eq!(
        std::fs::metadata(&in_gen0).expect("in meta").len(),
        RECLAIMED_STUB_LEN as u64
    );
    assert_eq!(
        std::fs::metadata(&ts_gen0).expect("ts meta").len(),
        RECLAIMED_STUB_LEN as u64
    );
    assert_eq!(
        in_ok.edges(Fk(600)).expect("in 600"),
        Some(in_rows[599].clone())
    );
    assert_eq!(
        ts_ok.get_range(600, 600, None).expect("ts 600"),
        vec![Some(ts_rows[599])]
    );
}

#[test]
fn txstat_deterministic_concurrent_stamp_during_segment_and_tail_swap() {
    let dir = TempDir::new().expect("tempdir");
    let ts = TxStat::create(dir.path()).expect("create txstat");
    let initial: Vec<TxStatRow> = (1..=500u64)
        .map(|i| TxStatRow {
            fee_sat: 100 + i,
            base: 180,
            wit_extra: 40,
        })
        .collect();
    ts.append_batch(0, &initial).expect("append stamped");
    ts.extend_or_truncate_to(600).expect("append hot unstamped");
    ts.flush().expect("flush");

    let updated_cold = TxStatRow {
        fee_sat: 77_777,
        base: 222,
        wit_extra: 99,
    };
    let updated_hot = TxStatRow {
        fee_sat: 88_888,
        base: 244,
        wit_extra: 111,
    };
    let mut seg_stamped = false;
    let mut tail_stamped = false;
    let mut quiescent_calls = 0usize;
    let stop = AtomicBool::new(false);

    // Inject deterministic stamps right before quiescent publication:
    //  - Call 1 (Phase 1 segment publish): update Fk(100) after raw read -> forces Phase 1 retry.
    //  - Call 3 (Phase 2 tail swap): stamp hot Fk(550) after stage_tail_copy -> forces Phase 2 retry.
    let rep = ts
        .compact_through(
            StemCompactOpts {
                target_fk: 500,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            |commit| {
                quiescent_calls += 1;
                if !seg_stamped {
                    seg_stamped = true;
                    ts.write_row(Fk(100), &updated_cold)?;
                } else if ts.cold_end() == 500 && !tail_stamped {
                    tail_stamped = true;
                    ts.write_row(Fk(550), &updated_hot)?;
                }
                commit()
            },
        )
        .expect("compact with deterministic overlapping stamps");

    assert_eq!(rep.cold_end, 500);
    assert_eq!(rep.segments_written, 1);
    assert!(rep.tail_swapped, "tail swap must succeed on retry");
    assert_eq!(
        quiescent_calls, 4,
        "expected seg retry + seg publish + tail retry + tail publish"
    );
    assert_eq!(
        ts.get_range(100, 100, None).expect("cold row"),
        vec![Some(updated_cold)],
        "phase 1 must not discard acknowledged stamp"
    );
    assert_eq!(
        ts.get_range(550, 550, None).expect("hot row"),
        vec![Some(updated_hot)],
        "phase 2 must not discard acknowledged hot stamp"
    );
    drop(ts);
    let reopened = TxStat::open(dir.path()).expect("reopen");
    assert_eq!(
        reopened.get_range(100, 100, None).expect("reopen cold row"),
        vec![Some(updated_cold)]
    );
    assert_eq!(
        reopened.get_range(550, 550, None).expect("reopen hot row"),
        vec![Some(updated_hot)]
    );
}

#[test]
fn gen0_accumulates_after_first_segment_when_below_reclaim_threshold() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_or_create_tiny(dir.path()).expect("create");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    for h in 0..12u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 40, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
    }
    store.flush_class_c_tip().expect("flush");
    let stop = AtomicBool::new(false);

    // 1. With production defaults (64 MiB reclaim, 4 MiB steady seg), < 1 MiB
    // buried at gen-0 cuts ZERO segments and triggers ZERO Class A sync barriers.
    let watched_stems = vec![
        dir.path().join("txout.body"),
        dir.path().join("input.body"),
        dir.path().join("txstat.body"),
    ];
    #[cfg(debug_assertions)]
    rbitcoin_store::file::arm_sync_barrier_trace(&watched_stems);
    let rep0 = store
        .compact_cold_stems_through(
            200,
            DEFAULT_MIN_TAIL_RECLAIM_BYTES,
            DEFAULT_STEADY_MIN_SEG_RAW_BYTES,
            &stop,
        )
        .expect("sub-1MiB gen0 skip");
    #[cfg(debug_assertions)]
    assert!(
        rbitcoin_store::file::take_sync_barrier_trace().is_empty(),
        "below-threshold compaction must not issue Class A sync barriers"
    );
    assert_eq!(rep0.txstat.segments_written, 0);
    assert_eq!(rep0.input.segments_written, 0);
    assert!(!dir.path().join("txstat.cold").exists());
    assert!(!dir.path().join("input.cold").exists());

    // 2. Even if an initial segment exists at tail_gen == 0 AND class_a.synced
    // already covers `target`, subsequent small blocks must accumulate without
    // cutting 1 seg/block or issuing redundant Class A sync barriers.
    let rep1 = store
        .compact_cold_stems_through(200, DEFAULT_MIN_TAIL_RECLAIM_BYTES, 0, &stop)
        .expect("forced first gen0 segment");
    assert_eq!(rep1.txstat.segments_written, 1);
    assert_eq!(rep1.input.segments_written, 1);
    assert!(!rep1.txstat.tail_swapped);
    assert!(!rep1.input.tail_swapped);
    // Pre-sync Class A past target 320 so class_a.synced already covers it.
    store.txs.sync_class_a_named(320).expect("pre-sync 320");

    for target in [240u64, 280, 320] {
        #[cfg(debug_assertions)]
        rbitcoin_store::file::arm_sync_barrier_trace(&watched_stems);
        let rep = store
            .compact_cold_stems_through(
                target,
                DEFAULT_MIN_TAIL_RECLAIM_BYTES,
                DEFAULT_STEADY_MIN_SEG_RAW_BYTES,
                &stop,
            )
            .expect("gen0 accumulation pass");
        #[cfg(debug_assertions)]
        assert!(
            rbitcoin_store::file::take_sync_barrier_trace().is_empty(),
            "below-threshold steady tick must not issue Class A sync barriers"
        );
        assert_eq!(rep.txstat.segments_written, 0);
        assert_eq!(rep.input.segments_written, 0);
        assert_eq!(rep.txstat.cold_end, 200);
        assert_eq!(rep.input.cold_end, 200);
    }
    let _ = watched_stems;
}

#[test]
fn txstat_sparse_unstamped_gap_respects_min_seg_raw_bytes() {
    let dir = TempDir::new().expect("tempdir");
    let ts = TxStat::create(dir.path()).expect("create txstat");
    // 1 stamped row followed by 149,999 unstamped rows: 1.2 MiB total eligible
    // (> 1 MiB gen-0 adoption floor), so the outer gate passes, while the
    // contiguous stamped prefix is only 8 bytes!
    let row = TxStatRow {
        fee_sat: 500,
        base: 180,
        wit_extra: 40,
    };
    ts.append_batch(0, &[row]).expect("append row 1");
    ts.extend_or_truncate_to(150_000)
        .expect("append 149_999 unstamped");
    ts.flush().expect("flush");

    let stop = AtomicBool::new(false);
    let rep1 = ts
        .compact_through(
            StemCompactOpts {
                target_fk: 150_000,
                min_reclaim_bytes: DEFAULT_MIN_TAIL_RECLAIM_BYTES,
                min_seg_raw_bytes: 16 * 1024,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("sparse gen-0 pass");
    assert_eq!(
        rep1.segments_written, 0,
        "1 stamped row ahead of an unstamped gap must not cut an 8-byte segment"
    );
    assert!(rep1.stopped_at_unstamped);
    assert_eq!(ts.cold_end(), 0);

    // Explicit min_seg_raw_bytes == 0 override still compacts the stamped prefix
    // (creating segment #1 so had_segments_at_start becomes true).
    ts.write_row(Fk(2), &row).expect("stamp row 2");
    let rep2 = ts
        .compact_through(
            StemCompactOpts {
                target_fk: 150_000,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("zero threshold override");
    assert_eq!(rep2.segments_written, 1);
    assert_eq!(rep2.cold_end, 2);
    assert!(rep2.stopped_at_unstamped);

    // Steady-state (`had_segments_at_start == true`): stamp row 3 ahead of
    // 149,997 unstamped rows (> 16 KiB eligible, but only 8 B contiguous).
    ts.write_row(Fk(3), &row).expect("stamp row 3");
    let rep3 = ts
        .compact_through(
            StemCompactOpts {
                target_fk: 150_000,
                min_reclaim_bytes: DEFAULT_MIN_TAIL_RECLAIM_BYTES,
                min_seg_raw_bytes: 16 * 1024,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("sparse steady pass");
    assert_eq!(
        rep3.segments_written, 0,
        "steady-state sparse stamp must not cut an 8-byte segment"
    );
    assert!(rep3.stopped_at_unstamped);
    assert_eq!(ts.cold_end(), 2);
}

#[test]
fn short_input_off_checkpoint_refuses_without_destroying_cold_segments() {
    let dir = TempDir::new().expect("tempdir");
    let inp = Input::create(dir.path()).expect("create input");
    let mut rows = Vec::with_capacity(2_000);
    for i in 1..=2_000u64 {
        rows.push(if i == 1 {
            vec![InputEdge::coinbase()]
        } else {
            vec![InputEdge {
                parent: Fk(i - 1),
                vout: 0,
            }]
        });
    }
    inp.append(&rows).expect("append 2000");
    inp.flush().expect("flush");
    let stop = AtomicBool::new(false);
    let rep = inp
        .compact_through(
            StemCompactOpts {
                target_fk: 1_500,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact 1500");
    assert_eq!(rep.cold_end, 1_500);
    assert!(rep.tail_swapped);
    drop(inp);

    // Pad gen-0 body to verify open refuses BEFORE reclaiming gen-0 as well.
    let gen0_path = dir.path().join("input.body");
    let mut gen0_bytes = std::fs::read(&gen0_path).expect("read gen0");
    gen0_bytes.resize(4096, 0x77);
    std::fs::write(&gen0_path, &gen0_bytes).expect("pad gen0");

    let loc_path = dir.path().join("input.loc");
    let off_path = dir.path().join("input.off");
    let manifest_path = dir.path().join("input.cold/manifest");
    let seg_path = dir.path().join("input.cold/seg.000001.zst");
    let loc_before = std::fs::read(&loc_path).expect("read loc");
    let off_orig = std::fs::read(&off_path).expect("read off");
    let manifest_before = std::fs::read(&manifest_path).expect("read manifest");
    let seg_before = std::fs::read(&seg_path).expect("read seg");

    // Truncate input.off to its 16-byte bare header (zero checkpoints -> checkpoint_prefix = 1,023).
    std::fs::write(
        &off_path,
        rbitcoin_store::file::encode_leading_header(
            rbitcoin_primitives::TableKind::ArrayLink,
            FILE_HEADER_LEN as u64,
        ),
    )
    .expect("truncate input.off");

    // Both named (Some(2_000)) and standalone (None / Input::open) must refuse
    // a short input.off below cold_end without destroying cold segments or manifest.
    let res = Input::open_through(dir.path(), Some(2_000));
    assert!(
        matches!(res, Err(StoreError::Corrupt(_))),
        "short input.off below durable prefix must refuse"
    );
    let standalone_res = Input::open(dir.path());
    assert!(
        matches!(standalone_res, Err(StoreError::Corrupt(_))),
        "standalone Input::open must refuse short input.off below cold_end"
    );
    // Manifest, committed segments, gen-0 body, and input.loc must all remain bit-for-bit untouched.
    assert_eq!(
        std::fs::read(&manifest_path).expect("manifest"),
        manifest_before
    );
    assert_eq!(std::fs::read(&seg_path).expect("seg"), seg_before);
    assert_eq!(std::fs::read(&gen0_path).expect("gen0"), gen0_bytes);
    assert_eq!(std::fs::read(&loc_path).expect("loc"), loc_before);

    // Restoring input.off allows clean reopen with all 2,000 rows intact.
    std::fs::write(&off_path, &off_orig).expect("restore input.off");
    let reopened = Input::open_through(dir.path(), Some(2_000)).expect("reopen restored");
    assert_eq!(reopened.count(), 2_000);
    assert_eq!(reopened.cold_end(), 1_500);
    assert_eq!(
        reopened.edges(Fk(1_500)).expect("fk 1500"),
        Some(rows[1_499].clone())
    );
    drop(reopened);

    // Shortening input.loc below durable named prefix (1,700 < 2,000, still > cold_end = 1,500)
    // must refuse BEFORE mutating input.off or shrinking the replacement tail.
    let tail_path = dir.path().join("input.cold/tail.000001.body");
    let tail_before = std::fs::read(&tail_path).expect("read tail");
    let off_before_short_loc = std::fs::read(&off_path).expect("read off");
    let mut short_loc = loc_before.clone();
    short_loc[8..16].copy_from_slice(&(FILE_HEADER_LEN as u64 + 1_700 * 2).to_le_bytes());
    std::fs::write(&loc_path, &short_loc).expect("shorten input.loc logical_len");
    let short_loc_res = Input::open_through(dir.path(), Some(2_000));
    assert!(
        matches!(short_loc_res, Err(StoreError::Corrupt(_))),
        "shortened compacted input.loc below durable prefix must refuse"
    );
    assert_eq!(
        std::fs::read(&tail_path).expect("tail"),
        tail_before,
        "replacement tail must not be shortened on refusal"
    );
    assert_eq!(
        std::fs::read(&off_path).expect("off"),
        off_before_short_loc,
        "input.off must not be shortened on refusal"
    );
    // Restoring ONLY input.loc recovers every single committed row cleanly!
    std::fs::write(&loc_path, &loc_before).expect("restore input.loc");
    let recovered =
        Input::open_through(dir.path(), Some(2_000)).expect("recover after loc restore");
    assert_eq!(recovered.count(), 2_000);
    let expected_all: Vec<Option<Vec<InputEdge>>> = rows.into_iter().map(Some).collect();
    assert_eq!(
        recovered.edges_span(1, 2_000).expect("edges_span 1..=2000"),
        expected_all
    );
}

#[test]
fn missing_txstat_cold_refuses_reclaimed_gen0_stub_instead_of_zero_extending() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_or_create_tiny(dir.path()).expect("create");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    let mut truth = Vec::new();
    for h in 0..16u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 80, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
        truth.extend(blk.rows);
    }
    store.flush_class_c_tip().expect("flush");
    let stop = AtomicBool::new(false);
    let rep = store.compact_cold_stems(6, 0, &stop).expect("compact");
    assert!(rep.txstat.tail_swapped);
    drop(store);

    // Move txstat.cold aside: reclaimed gen-0 txstat.body carries CLDRCLM1 marker,
    // so both TxStat::open and Store::open_tiny MUST refuse instead of zero-extending!
    let ts_cold = dir.path().join("txstat.cold");
    let ts_cold_bak = dir.path().join("txstat.cold.bak");
    std::fs::rename(&ts_cold, &ts_cold_bak).expect("move txstat.cold aside");
    assert!(matches!(
        TxStat::open(dir.path()),
        Err(StoreError::Corrupt(_))
    ));
    assert!(matches!(
        Store::open_tiny(dir.path()),
        Err(StoreError::Corrupt(_))
    ));

    // Restoring txstat.cold recovers every stamped row cleanly.
    std::fs::rename(&ts_cold_bak, &ts_cold).expect("restore txstat.cold");
    let reopened = Store::open_tiny(dir.path()).expect("reopen restored");
    assert_eq!(reopened.txs.txstat.cold_end(), 800);
    assert_eq!(
        reopened.txstat_row(Fk(100)).expect("row 100"),
        Some(truth[99].2)
    );
    drop(reopened);

    // Missing-meta recovery with ONLY the reclaimed txstat.body stub + moved catalog
    // remaining must refuse to wipe and leave txstat.cold.bak intact!
    std::fs::rename(&ts_cold, &ts_cold_bak).expect("move txstat.cold aside again");
    std::fs::remove_file(dir.path().join("meta")).expect("rm meta");
    for name in [
        "txid.body",
        "txout.body",
        "header.body",
        "confirmed.body",
        "seqsigwit.body",
        "spent.body",
        "input.body",
    ] {
        let _ = std::fs::remove_file(dir.path().join(name));
    }
    let _ = std::fs::remove_dir_all(dir.path().join("input.cold"));
    assert!(
        Store::open_or_create_tiny(dir.path()).is_err(),
        "reclaimed txstat.body stub must block missing-meta wipe"
    );
    assert!(
        ts_cold_bak.join("manifest").is_file(),
        "moved txstat.cold.bak must survive missing-meta refusal"
    );

    // Populated leftover gen-0 txstat.body (crash after manifest publish before
    // gen-0 reclaim) must ALSO block missing-meta wipe and preserve txstat.cold.bak!
    let mut pop_gen0 = rbitcoin_store::file::encode_leading_header(
        rbitcoin_primitives::TableKind::TxStat,
        TXSTAT_BODY_HEADER + 64,
    )
    .to_vec();
    pop_gen0.resize(TXSTAT_BODY_HEADER as usize + 64, 0x42);
    std::fs::write(dir.path().join("txstat.body"), &pop_gen0).expect("write populated gen0");
    assert!(
        Store::open_or_create_tiny(dir.path()).is_err(),
        "populated gen-0 txstat.body must block missing-meta wipe"
    );
    assert!(
        ts_cold_bak.join("manifest").is_file(),
        "moved txstat.cold.bak must survive missing-meta refusal with populated gen-0"
    );

    // Legitimate empty legacy txstat.body (all-zero header pad 16..32, no txstat.cold)
    // still opens and zero-extends cleanly.
    let leg_dir = TempDir::new().expect("legacy tempdir");
    let leg_store = Store::open_or_create_tiny(leg_dir.path()).expect("create legacy");
    let mut prev2 = Fk::NULL;
    let mut hash2 = [0u8; 32];
    let mut mark2 = 0u64;
    for h in 0..3u32 {
        let blk = append_test_block(&leg_store, h, prev2, hash2, 20, &mut mark2);
        prev2 = blk.hfk;
        hash2 = blk.hash;
    }
    leg_store.flush_class_c_tip().expect("flush legacy");
    drop(leg_store);
    let mut bare_legacy = rbitcoin_store::file::encode_leading_header(
        rbitcoin_primitives::TableKind::TxStat,
        TXSTAT_BODY_HEADER,
    )
    .to_vec();
    bare_legacy.resize(TXSTAT_BODY_HEADER as usize, 0);
    std::fs::write(leg_dir.path().join("txstat.body"), &bare_legacy).expect("write legacy bare");
    let leg_reopened = Store::open_tiny(leg_dir.path()).expect("legacy empty txstat extends");
    assert_eq!(leg_reopened.txs.txstat.count(), 60);
}

#[test]
fn store_sparse_txstat_gap_issues_zero_class_a_sync_barriers() {
    let dir = TempDir::new().expect("tempdir");
    let store = Store::open_or_create_tiny(dir.path()).expect("create");
    let mut prev = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    let mut mark = 0u64;
    // Append 10 blocks (100 txs/block = 1,000 creates), then pre-compact input
    // completely while resetting txstat to 1 stamped row + 999 unstamped rows.
    for h in 0..10u32 {
        let blk = append_test_block(&store, h, prev, prev_hash, 100, &mut mark);
        prev = blk.hfk;
        prev_hash = blk.hash;
    }
    store.flush_class_c_tip().expect("flush");
    let stop = AtomicBool::new(false);
    // Compact input all the way through 1,000 so input has zero remaining work.
    store
        .compact_cold_stems_through(1_000, 0, 0, &stop)
        .expect("initial compact");
    drop(store);

    // Replace txstat with 1 compacted segment (row 1) + 1 newly stamped row (row 2)
    // followed by 998 unstamped rows (999 * 8 = 7,992 B > 4 KiB min_seg_raw_bytes,
    // while contiguous stamped prefix is only 8 B!).
    std::fs::remove_dir_all(dir.path().join("txstat.cold")).expect("rm txstat.cold");
    for name in ["txstat.body", "txstat.ovf", "txstat.blk"] {
        std::fs::remove_file(dir.path().join(name)).expect("rm txstat file");
    }
    let fresh_ts = TxStat::create(dir.path()).expect("recreate txstat");
    let row = TxStatRow {
        fee_sat: 500,
        base: 180,
        wit_extra: 40,
    };
    fresh_ts.append_batch(0, &[row]).expect("append row 1");
    fresh_ts.extend_or_truncate_to(1_000).expect("extend 1000");
    fresh_ts.flush().expect("flush");
    fresh_ts
        .compact_through(
            StemCompactOpts {
                target_fk: 1,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("seed txstat seg 1");
    fresh_ts.write_row(Fk(2), &row).expect("stamp row 2");
    drop(fresh_ts);

    let store = Store::open_tiny(dir.path()).expect("reopen store");
    // Input is already compacted through 1,000; txstat has had_segments_at_start == true,
    // 7,992 B eligible (> 4 KiB), and only 8 B contiguous stamped ahead of the gap.
    let watched = vec![
        dir.path().join("txout.body"),
        dir.path().join("txstat.body"),
        dir.path().join("input.body"),
    ];
    #[cfg(debug_assertions)]
    rbitcoin_store::file::arm_sync_barrier_trace(&watched);
    let rep = store
        .compact_cold_stems_through(1_000, DEFAULT_MIN_TAIL_RECLAIM_BYTES, 4 * 1024, &stop)
        .expect("sparse store pass");
    #[cfg(debug_assertions)]
    assert!(
        rbitcoin_store::file::take_sync_barrier_trace().is_empty(),
        "sparse txstat gap with no input work must not trigger a Class A sync barrier"
    );
    assert_eq!(rep.txstat.segments_written, 0);
    assert!(rep.txstat.stopped_at_unstamped);
    assert_eq!(rep.txstat.cold_end, 1);
    assert_eq!(rep.input.segments_written, 0);
    let _ = watched;
}

#[test]
fn deferred_tail_retirement_reports_pending_until_reader_drops() {
    let dir = TempDir::new().expect("tempdir");
    let input = Input::create(dir.path()).expect("create input");
    let rows: Vec<Vec<InputEdge>> = (1..=300u64)
        .map(|i| {
            if i == 1 {
                vec![InputEdge::coinbase()]
            } else {
                vec![InputEdge {
                    parent: Fk(i - 1),
                    vout: 0,
                }]
            }
        })
        .collect();
    input.append(&rows).expect("append");
    input.flush().expect("flush");

    // Hold a live reader snapshot across the tail swap so retirement defers.
    let pinned = input.snapshot();
    let cb_hits = Arc::new(AtomicUsize::new(0));
    let cb_hits_clone = Arc::clone(&cb_hits);
    let stop = AtomicBool::new(false);
    let rep = input
        .compact_through(
            StemCompactOpts {
                target_fk: 200,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: Some(Arc::new(move || {
                    cb_hits_clone.fetch_add(1, Ordering::SeqCst);
                })),
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact while reader pinned");
    assert!(rep.tail_swapped);
    assert_eq!(
        rep.bytes_reclaimed, 0,
        "deferred tail swap must not report completed reclamation while reader holds old tail"
    );
    assert!(
        rep.bytes_reclaim_pending > 0,
        "deferred tail swap must report pending reclamation bytes"
    );
    assert_eq!(cb_hits.load(Ordering::SeqCst), 0);
    assert!(
        std::fs::metadata(dir.path().join("input.body"))
            .expect("gen0 meta")
            .len()
            > RECLAIMED_STUB_LEN as u64
    );

    // Dropping the last reader snapshot retires gen-0 and fires on_reclaim.
    drop(pinned);
    assert_eq!(cb_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        std::fs::metadata(dir.path().join("input.body"))
            .expect("gen0 meta after drop")
            .len(),
        RECLAIMED_STUB_LEN as u64
    );

    // A failed retirement (dir-sync failure on gen-1 -> gen-2) must not report
    // completed reclamation or invoke on_reclaim.
    #[cfg(all(unix, debug_assertions))]
    {
        let fail_hits = Arc::new(AtomicUsize::new(0));
        let fail_hits_clone = Arc::clone(&fail_hits);
        // Fail only the final retirement dir-sync:
        // 1: seg write dir-sync, 2: seg manifest dir-sync, 3: staged tail rename dir-sync,
        // 4: tail-swap manifest dir-sync, 5: retirement of tail.000001.body dir-sync.
        rbitcoin_store::io_handle::arm_fail_dir_sync_after(4, 1);
        let rep2 = input
            .compact_through(
                StemCompactOpts {
                    target_fk: 280,
                    min_reclaim_bytes: 0,
                    min_seg_raw_bytes: 0,
                    max_seg_raw_bytes: 64 * 1024,
                    stop: &stop,
                    on_reclaim: Some(Arc::new(move || {
                        fail_hits_clone.fetch_add(1, Ordering::SeqCst);
                    })),
                    before_first_write: None,
                },
                noop_quiescent,
            )
            .expect("compact succeeds even if post-commit retirement dir-sync fails");
        rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(0);
        assert!(rep2.tail_swapped);
        assert_eq!(rep2.bytes_reclaimed, 0);
        assert_eq!(rep2.bytes_reclaim_pending, 0);
        assert_eq!(
            fail_hits.load(Ordering::SeqCst),
            1,
            "size cache invalidator must still run when retirement altered directory before dir-sync failed"
        );
    }

    // An unpinned swap with no failure completes synchronously and reports bytes_reclaimed > 0.
    let ok_hits = Arc::new(AtomicUsize::new(0));
    let ok_hits_clone = Arc::clone(&ok_hits);
    let rep3 = input
        .compact_through(
            StemCompactOpts {
                target_fk: 300,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: Some(Arc::new(move || {
                    ok_hits_clone.fetch_add(1, Ordering::SeqCst);
                })),
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("unpinned swap");
    assert!(rep3.tail_swapped);
    assert!(rep3.bytes_reclaimed > 0);
    assert_eq!(rep3.bytes_reclaim_pending, 0);
    assert_eq!(ok_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn cold_input_truncation_keeps_gen0_tail_and_is_crash_restartable() {
    let dir = TempDir::new().expect("tempdir");
    let input = Input::create(dir.path()).expect("create input");
    let rows = vec![
        vec![InputEdge::coinbase()],
        vec![InputEdge {
            parent: Fk(1),
            vout: 0,
        }],
        vec![InputEdge {
            parent: Fk(2),
            vout: 0,
        }],
    ];
    input.append(&rows).expect("append 3 rows");
    input.flush().expect("flush");

    // Compact through FK 2 WITHOUT rolling gen-0 (tail_gen remains 0).
    let stop = AtomicBool::new(false);
    let rep = input
        .compact_through(
            StemCompactOpts {
                target_fk: 2,
                min_reclaim_bytes: u64::MAX,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact without tail roll");
    assert_eq!(rep.cold_end, 2);
    assert!(!rep.tail_swapped);

    // Snapshot input.loc / input.off / input.body before truncation so we can
    // also verify crash recovery between manifest commit and locator shrink.
    let loc_before = std::fs::read(dir.path().join("input.loc")).expect("read loc");
    let off_before = std::fs::read(dir.path().join("input.off")).expect("read off");
    let body_before = std::fs::read(dir.path().join("input.body")).expect("read body");

    // Truncate below cold_end (2 -> 1). Because tail_gen is still 0, truncation
    // must keep gen-0 intact instead of publishing a shorter replacement tail.
    input.truncate_to_count(1).expect("truncate to 1");
    input.flush().expect("flush truncated");
    assert_eq!(input.count(), 1);
    assert_eq!(input.edges(Fk(1)).expect("fk 1"), Some(rows[0].clone()));
    assert!(!dir.path().join("input.cold/tail.000001.body").exists());
    drop(input);

    // Simulate crash right after manifest commit and BEFORE input.loc/off/body shrank:
    // restore pre-truncate loc/off/body while keeping the post-truncate manifest.
    std::fs::write(dir.path().join("input.loc"), &loc_before).expect("restore loc");
    std::fs::write(dir.path().join("input.off"), &off_before).expect("restore off");
    std::fs::write(dir.path().join("input.body"), &body_before).expect("restore body");
    let recovered = Input::open(dir.path()).expect("standalone reopen must recover cleanly");
    assert_eq!(recovered.count(), 3);
    for (idx, want) in rows.iter().enumerate() {
        assert_eq!(
            recovered.edges(Fk(1 + idx as u64)).expect("edge"),
            Some(want.clone())
        );
    }

    // Now test the rolled-tail case (tail_gen = 1, gen-0 already 24 B RCLM stub):
    // compact through FK 2 WITH tail roll, then truncate to FK 1 and simulate a
    // crash between manifest publication and locator shrink.
    let rep2 = recovered
        .compact_through(
            StemCompactOpts {
                target_fk: 2,
                min_reclaim_bytes: 0,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact with tail roll");
    assert!(rep2.tail_swapped);
    let loc_rolled = std::fs::read(dir.path().join("input.loc")).expect("read loc rolled");
    let off_rolled = std::fs::read(dir.path().join("input.off")).expect("read off rolled");
    recovered
        .truncate_to_count(1)
        .expect("truncate rolled to 1");
    recovered.flush().expect("flush rolled");
    drop(recovered);

    // Restore pre-truncate loc/off (3 rows) against committed tail.000002.body (1 row)
    // and reclaimed gen-0 stub -> standalone Input::open must reconcile to 1 row.
    std::fs::write(dir.path().join("input.loc"), &loc_rolled).expect("restore loc rolled");
    std::fs::write(dir.path().join("input.off"), &off_rolled).expect("restore off rolled");
    let reconciled =
        Input::open(dir.path()).expect("standalone reopen must finish rolled truncation");
    assert_eq!(reconciled.count(), 1);
    assert_eq!(
        reconciled.edges(Fk(1)).expect("fk 1 reconciled"),
        Some(rows[0].clone())
    );
}

#[test]
fn dropped_cold_segments_stay_readable_until_pinned_snapshot_drops() {
    let dir = TempDir::new().expect("tempdir");
    let input = Input::create(dir.path()).expect("create input");
    let rows = vec![
        vec![InputEdge::coinbase()],
        vec![InputEdge {
            parent: Fk(1),
            vout: 0,
        }],
        vec![InputEdge {
            parent: Fk(2),
            vout: 0,
        }],
    ];
    input.append(&rows).expect("append 3 rows");
    input.flush().expect("flush");

    let stop = AtomicBool::new(false);
    let rep = input
        .compact_through(
            StemCompactOpts {
                target_fk: 2,
                min_reclaim_bytes: u64::MAX,
                min_seg_raw_bytes: 0,
                max_seg_raw_bytes: 64 * 1024,
                stop: &stop,
                on_reclaim: None,
                before_first_write: None,
            },
            noop_quiescent,
        )
        .expect("compact seg 1 without rolling gen-0");
    assert_eq!(rep.cold_end, 2);
    let seg_path = dir.path().join("input.cold/seg.000001.zst");
    assert!(seg_path.exists());

    // Pin a reader snapshot of the cold segment before truncating below cold_end.
    let pinned = input.snapshot();
    input.truncate_to_count(1).expect("truncate gen-0 to 1");
    assert!(
        seg_path.exists(),
        "dropped segment must stay on disk while a reader snapshot still references it"
    );
    // Evict cached FD and read uncached directly via the pinned snapshot.
    pinned.cold.evict_fd(1);
    let seg = pinned.cold.find_segment(1).expect("pinned seg 1");
    let f = pinned
        .cold
        .open_seg_file(seg)
        .expect("uncached reopen via pinned snapshot must succeed");
    let raw = seg
        .read_frame_with_file(&f, 0, None)
        .expect("decode pinned cold frame");
    drop(f);
    let dec = rbitcoin_store::cold_seg::decode_input_frame(1, 2, &raw).expect("decode edges");
    assert_eq!(dec.edges_for(1), Some(rows[0].as_slice()));
    assert_eq!(dec.edges_for(2), Some(rows[1].as_slice()));

    // Once the final pinned snapshot drops, the retired segment is unlinked.
    drop(pinned);
    assert!(
        !seg_path.exists(),
        "retired segment must be unlinked once its last snapshot drops"
    );
}
