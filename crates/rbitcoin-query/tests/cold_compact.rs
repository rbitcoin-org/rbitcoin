use rbitcoin_primitives::{merkle_root_from_txids, Fk, Height};
use rbitcoin_query::cold_compact::{ColdCompactConfig, ColdCompactStep, ColdCompactWorker};
use rbitcoin_query::{spawn_cold_compactor, Query};
use rbitcoin_store::cold_seg::{
    should_reclaim_tail, ColdCompactReport, StoreColdCompactReport, DEFAULT_MIN_TAIL_RECLAIM_BYTES,
    INITIAL_TAIL_RECLAIM_MIN_BYTES,
};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::header_table::block_header_hash;
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::tx_table::{InputRecord, OutputRecord, TxRecord};
use rbitcoin_store::{ClassCWrite, HeaderRecord, InputParent, Store, TxStatRow};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn append_blocks(
    store: &Store,
    from_h: u32,
    count: u32,
    prev_hfk: &mut Fk,
    prev_hash: &mut [u8; 32],
) {
    let txs_per_block = 50usize;
    for h in from_h..from_h + count {
        let base_fk = store.txs.count();
        let mut items = Vec::with_capacity(txs_per_block);
        let mut stats = Vec::with_capacity(txs_per_block);
        let mut txids = Vec::with_capacity(txs_per_block);
        for i in 0..txs_per_block {
            let mut txid = [0u8; 32];
            txid[0..4].copy_from_slice(&h.to_le_bytes());
            txid[4..8].copy_from_slice(&(i as u32).to_le_bytes());
            txids.push(txid);
            let ins = if i == 0 || base_fk == 0 {
                vec![InputRecord {
                    prev_txid: [0u8; 32],
                    parent: InputParent::Coinbase,
                    sequence: u32::MAX,
                    script_sig: vec![1, 0],
                    witness: vec![],
                }]
            } else {
                vec![InputRecord {
                    prev_txid: [0u8; 32],
                    parent: InputParent::Prevout {
                        create_fk: Fk(base_fk),
                        vout: 0,
                    },
                    sequence: u32::MAX,
                    script_sig: vec![],
                    witness: vec![],
                }]
            };
            let outs = vec![OutputRecord::unspent(1000, vec![0x51])];
            let rec = TxRecord {
                txid,
                version: 2,
                locktime: 0,
                input_count: ins.len() as u32,
                output_count: 1,
            };
            items.push((rec, ins, outs));
            stats.push(TxStatRow {
                fee_sat: if i == 0 { 0 } else { 200 },
                base: 140,
                wit_extra: 0,
            });
        }
        let fks = store
            .txs
            .put_full_batch_indexed_with_txstat(&items, true, &stats)
            .expect("put batch");
        let merkle_root = merkle_root_from_txids(&txids);
        let hash = block_header_hash(1, prev_hash, &merkle_root, 1_700_000_000 + h, 0x207fffff, h);
        let hdr = HeaderRecord {
            prev_fk: *prev_hfk,
            version: 1,
            timestamp: 1_700_000_000 + h,
            bits: 0x207fffff,
            nonce: h,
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
        store.confirmed.set(&w, Height(h), hfk).expect("confirmed");
        store
            .height_fence
            .write()
            .unwrap()
            .extend(h, fks[0], txs_per_block as u32);
        *prev_hfk = hfk;
        *prev_hash = hash;
    }
    store.flush_class_c_tip().expect("flush tip");
}

#[test]
fn should_reclaim_tail_policy_covers_gen0_steady_state_and_small_chains() {
    let mib = INITIAL_TAIL_RECLAIM_MIN_BYTES;
    let steady = DEFAULT_MIN_TAIL_RECLAIM_BYTES;
    // Zero reclaimable bytes never swaps.
    assert!(!should_reclaim_tail(0, 0, 0, 0));
    assert!(!should_reclaim_tail(1, 0, 0, steady));
    // Explicit min_reclaim_bytes == 0 swaps whenever reclaim > 0.
    assert!(should_reclaim_tail(1, 8, 500 * mib, 0));
    // Gen-0 adoption reclaims once >= 1 MiB (e.g. Signet txstat.body ~18 MiB).
    assert!(!should_reclaim_tail(0, mib - 1, 5 * mib, steady));
    assert!(should_reclaim_tail(0, 18 * mib, 2 * mib, steady));
    // Steady-state mainnet (large remaining tail) waits until 64 MiB.
    assert!(!should_reclaim_tail(1, 10 * mib, 200 * mib, steady));
    assert!(should_reclaim_tail(1, steady, 200 * mib, steady));
    // Steady-state small chain (remaining tail < reclaimable >= 1 MiB) swaps at <= 2x write amp.
    assert!(should_reclaim_tail(1, 2 * mib, mib, steady));
    assert!(!should_reclaim_tail(1, mib / 2, 1024, steady));
}

#[test]
fn cold_compact_worker_waits_for_indexes_compacts_once_per_eligible_and_tracks_tip() {
    let dir = TempDir::new().expect("tempdir");
    let query = Query::open_or_create_tiny(dir.path()).expect("create query");
    query
        .set_block_filter_index(true)
        .expect("query with filters");
    let mut prev_hfk = Fk::NULL;
    let mut prev_hash = [0u8; 32];
    append_blocks(query.store(), 0, 20, &mut prev_hfk, &mut prev_hash);
    let stop = AtomicBool::new(false);
    let cfg = ColdCompactConfig {
        burial_depth: 10,
        min_reclaim_bytes: 0,
        min_seg_raw_bytes: 0,
        poll_interval: Duration::from_millis(10),
    };
    let mut worker = ColdCompactWorker::new();

    // Filter index watermark starts at 0 <= tip (19), so compactor defers while indexes catch up.
    assert_eq!(
        worker.step(&query, cfg, &stop),
        ColdCompactStep::WaitingForIndexes
    );
    assert_eq!(query.store().txs.input.cold_end(), 0);
    assert_eq!(query.store().txs.txstat.cold_end(), 0);

    // Without laggy indexes, worker compacts buried prefix 0..=9 (500 creates).
    let dir2 = TempDir::new().expect("tempdir2");
    let query2 = Query::open_or_create_tiny(dir2.path()).expect("create query2");
    let mut prev2 = Fk::NULL;
    let mut hash2 = [0u8; 32];
    append_blocks(query2.store(), 0, 20, &mut prev2, &mut hash2);
    let mut worker2 = ColdCompactWorker::new();
    match worker2.step(&query2, cfg, &stop) {
        ColdCompactStep::Compacted(rep) => {
            assert_eq!(rep.eligible_fk, 10 * 50);
            assert_eq!(rep.txstat.cold_end, 10 * 50);
            assert_eq!(rep.input.cold_end, 10 * 50);
            assert!(rep.txstat.tail_swapped);
            assert!(rep.input.tail_swapped);
        }
        other => panic!("expected Compacted, got {other:?}"),
    }
    // Second call at the same tip is Idle (no busy-spin).
    assert_eq!(worker2.step(&query2, cfg, &stop), ColdCompactStep::Idle);

    // Advance tip by 5 blocks -> compacts newly buried 10..=14 (750 creates total).
    append_blocks(query2.store(), 20, 5, &mut prev2, &mut hash2);
    match worker2.step(&query2, cfg, &stop) {
        ColdCompactStep::Compacted(rep) => {
            assert_eq!(rep.eligible_fk, 15 * 50);
            assert_eq!(rep.txstat.cold_end, 15 * 50);
            assert_eq!(rep.input.cold_end, 15 * 50);
        }
        other => panic!("expected second Compacted, got {other:?}"),
    }
}

#[test]
fn cold_compact_worker_bounded_retries_and_resets_on_tip_advance() {
    let stop = AtomicBool::new(false);
    let mut worker = ColdCompactWorker::new();
    let attempts = AtomicUsize::new(0);

    // Fail 3 times at tip 100 -> exhausts retries at tip 100.
    for _ in 0..ColdCompactWorker::MAX_RETRIES {
        let step = worker.step_lazy(
            Some(100),
            false,
            &stop,
            || Ok(5_000),
            |_| {
                attempts.fetch_add(1, Ordering::Relaxed);
                Err(StoreError::Corrupt("injected transient failure"))
            },
        );
        assert!(matches!(
            step,
            ColdCompactStep::Idle | ColdCompactStep::RetryExhausted
        ));
    }
    assert_eq!(attempts.load(Ordering::Relaxed), 3);
    // Fourth call at tip 100 does not call closure again.
    let step = worker.step_lazy(
        Some(100),
        false,
        &stop,
        || Ok(5_000),
        |_| {
            attempts.fetch_add(1, Ordering::Relaxed);
            Ok(StoreColdCompactReport::default())
        },
    );
    assert_eq!(step, ColdCompactStep::RetryExhausted);
    assert_eq!(attempts.load(Ordering::Relaxed), 3);

    // Tip advances to 101 -> retry budget resets and succeeds!
    let ok_rep = StoreColdCompactReport {
        eligible_fk: 5_100,
        txstat: ColdCompactReport {
            cold_end: 5_100,
            ..Default::default()
        },
        input: ColdCompactReport {
            cold_end: 5_100,
            ..Default::default()
        },
    };
    let step = worker.step_lazy(
        Some(101),
        false,
        &stop,
        || Ok(5_100),
        |_| {
            attempts.fetch_add(1, Ordering::Relaxed);
            Ok(ok_rep)
        },
    );
    assert_eq!(step, ColdCompactStep::Compacted(ok_rep));
    assert_eq!(attempts.load(Ordering::Relaxed), 4);
}

#[test]
fn spawn_cold_compactor_exits_promptly_on_stop_flag() {
    let dir = TempDir::new().expect("tempdir");
    let query = Arc::new(Query::open_or_create_tiny(dir.path()).expect("create query"));
    let stop = Arc::new(AtomicBool::new(false));
    let handle = spawn_cold_compactor(Arc::clone(&query), Arc::clone(&stop));
    let t0 = Instant::now();
    stop.store(true, Ordering::Release);
    handle.join().expect("cold compactor joined cleanly");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "cold compactor took too long to stop: {:?}",
        t0.elapsed()
    );
}

#[test]
fn cold_compact_worker_skips_eligible_scan_when_idle_or_waiting_and_tracks_reorg() {
    let stop = AtomicBool::new(false);
    let mut worker = ColdCompactWorker::new();
    let eligible_scans = AtomicUsize::new(0);
    let runs = AtomicUsize::new(0);

    // 1. While indexes are behind, compute_eligible is NEVER called.
    for _ in 0..5 {
        let step = worker.step_lazy(
            Some(100),
            true,
            &stop,
            || {
                eligible_scans.fetch_add(1, Ordering::Relaxed);
                Ok(5_000)
            },
            |_| {
                runs.fetch_add(1, Ordering::Relaxed);
                Ok(StoreColdCompactReport::default())
            },
        );
        assert_eq!(step, ColdCompactStep::WaitingForIndexes);
    }
    assert_eq!(eligible_scans.load(Ordering::Relaxed), 0);
    assert_eq!(runs.load(Ordering::Relaxed), 0);

    // 2. Indexes catch up at tip 100: scans once and compacts.
    let step = worker.step_lazy(
        Some(100),
        false,
        &stop,
        || {
            eligible_scans.fetch_add(1, Ordering::Relaxed);
            Ok(5_000)
        },
        |el| {
            runs.fetch_add(1, Ordering::Relaxed);
            Ok(StoreColdCompactReport {
                eligible_fk: el,
                ..Default::default()
            })
        },
    );
    assert!(matches!(step, ColdCompactStep::Compacted(_)));
    assert_eq!(eligible_scans.load(Ordering::Relaxed), 1);
    assert_eq!(runs.load(Ordering::Relaxed), 1);

    // 3. Repeated idle polls at unchanged tip 100 do ZERO height_fence scans.
    for _ in 0..5 {
        let step = worker.step_lazy(
            Some(100),
            false,
            &stop,
            || {
                eligible_scans.fetch_add(1, Ordering::Relaxed);
                Ok(5_000)
            },
            |_| {
                runs.fetch_add(1, Ordering::Relaxed);
                Ok(StoreColdCompactReport::default())
            },
        );
        assert_eq!(step, ColdCompactStep::Idle);
    }
    assert_eq!(eligible_scans.load(Ordering::Relaxed), 1);
    assert_eq!(runs.load(Ordering::Relaxed), 1);

    // 4. Ordinary downward reorg (5_000 -> 4_200 -> 4_600) lowers the cursor
    // when eligibility retreats so subsequent advancement to 4_600 still compacts.
    let step = worker.step_lazy(
        Some(95),
        false,
        &stop,
        || {
            eligible_scans.fetch_add(1, Ordering::Relaxed);
            Ok(4_200)
        },
        |_| {
            runs.fetch_add(1, Ordering::Relaxed);
            Ok(StoreColdCompactReport::default())
        },
    );
    assert_eq!(step, ColdCompactStep::Idle);
    assert_eq!(runs.load(Ordering::Relaxed), 1);

    let step = worker.step_lazy(
        Some(98),
        false,
        &stop,
        || {
            eligible_scans.fetch_add(1, Ordering::Relaxed);
            Ok(4_600)
        },
        |el| {
            runs.fetch_add(1, Ordering::Relaxed);
            Ok(StoreColdCompactReport {
                eligible_fk: el,
                ..Default::default()
            })
        },
    );
    assert!(matches!(step, ColdCompactStep::Compacted(r) if r.eligible_fk == 4_600));
    assert_eq!(runs.load(Ordering::Relaxed), 2);

    // 5. Deep reorg dropping eligibility to 0 resets the cursor so later recovery compacts.
    let step = worker.step_lazy(
        Some(5),
        false,
        &stop,
        || {
            eligible_scans.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        },
        |_| {
            runs.fetch_add(1, Ordering::Relaxed);
            Ok(StoreColdCompactReport::default())
        },
    );
    assert_eq!(step, ColdCompactStep::Idle);
    let step = worker.step_lazy(
        Some(15),
        false,
        &stop,
        || {
            eligible_scans.fetch_add(1, Ordering::Relaxed);
            Ok(500)
        },
        |el| {
            runs.fetch_add(1, Ordering::Relaxed);
            Ok(StoreColdCompactReport {
                eligible_fk: el,
                ..Default::default()
            })
        },
    );
    assert!(matches!(step, ColdCompactStep::Compacted(r) if r.eligible_fk == 500));
    assert_eq!(runs.load(Ordering::Relaxed), 3);
}
