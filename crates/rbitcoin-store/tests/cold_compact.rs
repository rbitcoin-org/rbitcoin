use rbitcoin_primitives::{merkle_root_from_txids, Fk, Height, SCHEMA_VERSION};
use rbitcoin_store::cold_seg::{StemCompactOpts, COLD_SEG_TARGET_RAW_BYTES};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::header_table::block_header_hash;
use rbitcoin_store::index_build_uring::{read_index_window, IndexHeight};
use rbitcoin_store::input::InputEdge;
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::tx_table::{InputRecord, OutputRecord, TxRecord};
use rbitcoin_store::txstat::{pack_cell, TxStat, TxStatRow, TXSTAT_BODY_HEADER};
use rbitcoin_store::{ClassCWrite, HeaderRecord, InputParent, Store};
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
                max_seg_raw_bytes: 128 * 1024,
                stop: &stop,
                on_reclaim: None,
            },
            noop_quiescent,
        )
        .expect("compact txstat");
    assert_eq!(rep.cold_end, total);
    assert!(rep.stopped_at_unstamped);
    assert!(rep.tail_swapped);
    assert!(rep.segments_written >= 1);
    assert_eq!(ts.cold_end(), total);

    // Gen-0 txstat.body must now be the 32 B bare header.
    let gen0_after = std::fs::metadata(TxStat::body_path(dir.path()))
        .expect("meta after")
        .len();
    assert_eq!(gen0_after, TXSTAT_BODY_HEADER);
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
    assert_eq!(win.blocks.len(), 4);
    for blk in &win.blocks {
        for (tx, got_edges) in blk.txs.iter().zip(&blk.edges) {
            let expected_edges = &ground_truth[(tx.fk.0 - 1) as usize].1;
            assert_eq!(
                got_edges, expected_edges,
                "uring mismatch at fk {}",
                tx.fk.0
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
