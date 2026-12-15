use rbitcoin_primitives::{Fk, Height, TableKind, SCHEMA_VERSION};
use rbitcoin_store::cold_seg::{
    manifest_path, seg_file_name, tail_file_name, ColdCodec, ColdManifest, ColdSegment,
    RECLAIMED_STUB_LEN,
};
use rbitcoin_store::error::StoreError;
use rbitcoin_store::file::FILE_HEADER_LEN;
use rbitcoin_store::index_build_uring::{read_index_window, read_window, IndexHeight, Reader};
use rbitcoin_store::input::{Input, InputEdge};
use rbitcoin_store::store::{check_meta, Store, StoreLayout};
use rbitcoin_store::tx_table::{InputParent, InputRecord, OutputRecord, TxRecord};
use rbitcoin_store::txstat::{TxStat, TxStatRow, TXSTAT_BODY_HEADER};
use rbitcoin_store::ClassCWrite;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

fn tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "rbitcoin-cold-compact-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_tx(i: u64, parent: Option<Fk>) -> (TxRecord, Vec<InputRecord>, Vec<OutputRecord>) {
    let mut txid = [0u8; 32];
    txid[..8].copy_from_slice(&i.to_le_bytes());
    let ins = match parent {
        None => vec![InputRecord {
            prev_txid: [0u8; 32],
            parent: InputParent::Coinbase,
            sequence: 0xffff_ffff,
            script_sig: vec![0x01, 0x01],
            witness: Vec::new(),
        }],
        Some(pfk) => vec![
            InputRecord {
                prev_txid: [0u8; 32],
                parent: InputParent::Prevout {
                    create_fk: pfk,
                    vout: 0,
                },
                sequence: 0xffff_fffe,
                script_sig: Vec::new(),
                witness: vec![vec![0xaa; 8]],
            },
            InputRecord {
                prev_txid: [0u8; 32],
                parent: InputParent::Prevout {
                    create_fk: pfk,
                    vout: 1,
                },
                sequence: 0xffff_fffe,
                script_sig: Vec::new(),
                witness: vec![vec![0xbb; 8]],
            },
        ],
    };
    let outs = vec![
        OutputRecord::unspent(50_000 + i, vec![0x51, 0x20, 0x01]),
        OutputRecord::unspent(25_000 + i, vec![0x51, 0x20, 0x02]),
    ];
    let rec = TxRecord {
        txid,
        version: 2,
        locktime: 0,
        input_count: ins.len() as u32,
        output_count: outs.len() as u32,
    };
    (rec, ins, outs)
}

fn make_stat(i: u64) -> TxStatRow {
    TxStatRow {
        fee_sat: (i % 17) * 100 + 250,
        base: 180 + (i % 64) as u32,
        wit_extra: (i % 128) as u32,
    }
}

fn write_meta_ver(dir: &Path, ver: u16) {
    let mut b = rbitcoin_primitives::STORE_MAGIC.to_vec();
    b.extend_from_slice(&ver.to_le_bytes());
    std::fs::write(dir.join("meta"), b).unwrap();
}

fn make_header(prev_fk: Fk, prev_hash: [u8; 32], nonce: u32) -> rbitcoin_store::HeaderRecord {
    let version = 1i32;
    let merkle_root = [0u8; 32];
    let timestamp = 1_700_000_000 + nonce;
    let bits = 0x1d00ffffu32;
    let mut raw = [0u8; 80];
    raw[0..4].copy_from_slice(&version.to_le_bytes());
    raw[4..36].copy_from_slice(&prev_hash);
    raw[36..68].copy_from_slice(&merkle_root);
    raw[68..72].copy_from_slice(&timestamp.to_le_bytes());
    raw[72..76].copy_from_slice(&bits.to_le_bytes());
    raw[76..80].copy_from_slice(&nonce.to_le_bytes());
    let hash = rbitcoin_primitives::sha256::sha256d(&raw);
    rbitcoin_store::HeaderRecord {
        prev_fk,
        version,
        timestamp,
        bits,
        nonce,
        merkle_root,
        hash,
        size: 0,
        weight: 0,
    }
}

fn append_blocks(
    s: &Store,
    n_blocks: usize,
    txs_per_block: usize,
) -> (Vec<IndexHeight>, Vec<TxStatRow>, Vec<Vec<InputEdge>>) {
    let w = ClassCWrite::for_test();
    let mut heights = Vec::with_capacity(n_blocks);
    let mut expected_stats = Vec::new();
    let mut expected_edges = Vec::new();
    let mut next_i = s.txs.count() + 1;
    let start_h = s.tip_height().map_or(0, |h| h.0 + 1);
    let (mut prev_header, mut prev_hash) = match s.tip_height() {
        Some(h) => {
            let hfk = s.confirmed.get(h).unwrap().unwrap();
            let rec = s.headers.get(hfk).unwrap();
            (hfk, rec.hash)
        }
        None => (Fk::NULL, [0u8; 32]),
    };
    for b in 0..n_blocks {
        let h_num = start_h + b as u32;
        let mut items = Vec::with_capacity(txs_per_block);
        let mut stats = Vec::with_capacity(txs_per_block);
        for t in 0..txs_per_block {
            let parent = if next_i == 1 || t == 0 {
                None
            } else {
                Some(Fk(next_i - 1))
            };
            let item = make_tx(next_i, parent);
            let edges: Vec<InputEdge> = item
                .1
                .iter()
                .map(|inp| match inp.parent {
                    InputParent::Prevout { create_fk, vout } => InputEdge {
                        parent: create_fk,
                        vout,
                    },
                    _ => InputEdge::coinbase(),
                })
                .collect();
            let stat = make_stat(next_i);
            expected_stats.push(stat);
            expected_edges.push(edges);
            items.push(item);
            stats.push(stat);
            next_i += 1;
        }
        let fks = s
            .txs
            .put_full_batch_indexed_with_txstat(&items, true, &stats)
            .unwrap();
        let hdr = make_header(prev_header, prev_hash, h_num);
        let hfk = s.put_header(&hdr).unwrap();
        s.header_txs
            .put_range(&w, hfk, fks[0], fks.len() as u32)
            .unwrap();
        s.confirmed.set(&w, Height(h_num), hfk).unwrap();
        s.strong_tx
            .set_strong_range(&w, fks[0], fks.len() as u32, hfk)
            .unwrap();
        heights.push(IndexHeight {
            height: Height(h_num),
            header_fk: hfk,
            first: fks[0],
            n: fks.len() as u32,
            tweaks: false,
        });
        prev_header = hfk;
        prev_hash = hdr.hash;
    }
    (heights, expected_stats, expected_edges)
}

#[test]
fn ibd_roll_and_seal_bounds_raw_tail_and_serves_all_readers() {
    let dir = tmp_dir("ibd-roll");
    let s = Store::create_tiny(&dir).unwrap();
    // 2 KiB segment target so ~800 txs trigger multiple rolls during append.
    s.txs.txstat.set_cold_seg_target_bytes(2048);
    s.txs.input.set_cold_seg_target_bytes(2048);

    let (heights, exp_stats, exp_edges) = append_blocks(&s, 20, 40);
    s.txs.finish_pending_cold_seals().unwrap();

    assert!(s.txs.txstat.cold_segment_count() >= 2);
    assert!(s.txs.input.cold_segment_count() >= 2);
    assert!(s.txs.txstat.tail_gen() >= 2);
    assert!(s.txs.input.tail_gen() >= 2);
    // Active raw tails stay bounded (~target) and gen-0 bodies are 24 B RCLM stubs.
    assert!(
        s.txs.txstat.active_tail().file().logical_len() <= TXSTAT_BODY_HEADER + 4096,
        "txstat tail should stay bounded"
    );
    assert!(
        s.txs.input.active_tail().file().logical_len() <= FILE_HEADER_LEN as u64 + 4096,
        "input tail should stay bounded"
    );
    assert_eq!(
        std::fs::metadata(TxStat::body_path(&dir)).unwrap().len(),
        RECLAIMED_STUB_LEN as u64
    );
    assert_eq!(
        std::fs::metadata(Input::body_path(&dir)).unwrap().len(),
        RECLAIMED_STUB_LEN as u64
    );

    let total = exp_stats.len() as u64;
    // Point + range reads across cold, straddling, and hot tail.
    let all_stats = s.txs.txstat.get_range(1, total, None).unwrap();
    assert_eq!(
        all_stats,
        exp_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    for (i, want) in exp_stats.iter().enumerate() {
        let cell = s.txs.txstat.get_cell(Fk(i as u64 + 1)).unwrap();
        assert_eq!(
            rbitcoin_store::txstat::parse_cell(cell).unwrap(),
            rbitcoin_store::txstat::CellParse::Complete(*want)
        );
    }
    let all_edges = s.txs.input.edges_span(1, total).unwrap();
    assert_eq!(
        all_edges,
        exp_edges.iter().cloned().map(Some).collect::<Vec<_>>()
    );
    for (i, want) in exp_edges.iter().enumerate() {
        assert_eq!(
            s.txs.input.edges(Fk(i as u64 + 1)).unwrap().as_deref(),
            Some(want.as_slice())
        );
    }

    // Completion-session index builder (native + serial) reads cold, straddling, and hot.
    let win_native = read_index_window(&s.txs, &heights).unwrap();
    let win_serial = read_window(&s.txs, &heights, &mut Reader::Serial).unwrap();
    assert_eq!(win_native.blocks.len(), heights.len());
    assert_eq!(win_serial.blocks.len(), heights.len());
    let mut flat_idx = 0usize;
    for (bn, bs) in win_native.blocks.iter().zip(&win_serial.blocks) {
        assert_eq!(bn.edges, bs.edges);
        for e in &bn.edges {
            assert_eq!(e, &exp_edges[flat_idx]);
            flat_idx += 1;
        }
    }

    // Clean shutdown + reopen preserves every segment and row.
    s.flush_for_shutdown(true).unwrap();
    drop(s);
    let reopened = Store::open_tiny(&dir).unwrap();
    assert_eq!(reopened.txs.txstat.count(), total);
    assert_eq!(reopened.txs.input.count(), total);
    assert_eq!(
        reopened.txs.txstat.get_range(1, total, None).unwrap(),
        exp_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        reopened.txs.input.edges_span(1, total).unwrap(),
        exp_edges.iter().cloned().map(Some).collect::<Vec<_>>()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn assert_reclaimed_gen0(dir: &Path) {
    assert_eq!(
        std::fs::metadata(TxStat::body_path(dir)).unwrap().len(),
        RECLAIMED_STUB_LEN as u64
    );
    assert_eq!(
        std::fs::metadata(Input::body_path(dir)).unwrap().len(),
        RECLAIMED_STUB_LEN as u64
    );
}

#[cfg(debug_assertions)]
#[test]
fn schema_31_to_32_startup_migration_and_crash_restart() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    // 1. Large legacy Schema 31 store migrates on open -> meta 32 + RCLM stubs.
    let dir = tmp_dir("migrate-31");
    let (exp_stats, exp_edges);
    {
        let s = Store::create_tiny(&dir).unwrap();
        let (_, stats, edges) = append_blocks(&s, 15, 40);
        exp_stats = stats;
        exp_edges = edges;
        assert_eq!((s.txs.txstat.tail_gen(), s.txs.input.tail_gen()), (0, 0));
        s.flush_for_shutdown(true).unwrap();
    }
    write_meta_ver(&dir, 31);
    let orig_txstat_body = std::fs::read(TxStat::body_path(&dir)).unwrap();
    let orig_input_body = std::fs::read(Input::body_path(&dir)).unwrap();
    assert!(orig_txstat_body.len() > 2048 && orig_input_body.len() > 2048);

    let total = exp_stats.len() as u64;
    let migrated = with_cold_seg_target_for_test(2048, || Store::open_tiny(&dir).unwrap());
    assert_eq!(check_meta(&dir).unwrap(), SCHEMA_VERSION);
    assert!(migrated.txs.txstat.cold_segment_count() >= 2);
    assert!(migrated.txs.input.cold_segment_count() >= 2);
    assert_eq!(
        (
            migrated.txs.txstat.tail_gen(),
            migrated.txs.input.tail_gen()
        ),
        (1, 1)
    );
    assert_reclaimed_gen0(&dir);
    assert_eq!(
        migrated.txs.txstat.get_range(1, total, None).unwrap(),
        exp_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        migrated.txs.input.edges_span(1, total).unwrap(),
        exp_edges.iter().cloned().map(Some).collect::<Vec<_>>()
    );
    drop(migrated);

    // 2. Mid-migration crash (catalogs published, meta still 31, gen-0 intact) resumes cleanly.
    std::fs::write(TxStat::body_path(&dir), &orig_txstat_body).unwrap();
    std::fs::write(Input::body_path(&dir), &orig_input_body).unwrap();
    write_meta_ver(&dir, 31);
    let resumed = with_cold_seg_target_for_test(2048, || Store::open_tiny(&dir).unwrap());
    assert_eq!(check_meta(&dir).unwrap(), SCHEMA_VERSION);
    assert_reclaimed_gen0(&dir);
    assert_eq!(
        resumed.txs.txstat.get_range(1, total, None).unwrap(),
        exp_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    drop(resumed);

    // 3. Future schema (33) refuses with BadSchema(33).
    write_meta_ver(&dir, SCHEMA_VERSION + 1);
    assert!(matches!(
        Store::open_tiny(&dir),
        Err(StoreError::BadSchema(v)) if v == SCHEMA_VERSION + 1
    ));

    // 4. Small (< target) Schema 31 store stays on gen-0 with zero .cold/ created.
    let small_dir = tmp_dir("migrate-small");
    {
        let s = Store::create_tiny(&small_dir).unwrap();
        append_blocks(&s, 2, 5);
        s.flush_for_shutdown(true).unwrap();
    }
    write_meta_ver(&small_dir, 31);
    let s_small = Store::open_tiny(&small_dir).unwrap();
    assert_eq!(check_meta(&small_dir).unwrap(), SCHEMA_VERSION);
    assert_eq!(
        (s_small.txs.txstat.tail_gen(), s_small.txs.input.tail_gen()),
        (0, 0)
    );
    assert!(!TxStat::cold_dir(&small_dir).exists() && !Input::cold_dir(&small_dir).exists());
    drop(s_small);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&small_dir);
}

#[test]
fn crash_with_unsealed_raw_segment_reads_and_seals_on_reopen() {
    let dir = tmp_dir("raw-crash");
    let (heights, exp_stats, exp_edges);
    {
        let s = Store::create_tiny(&dir).unwrap();
        s.txs.txstat.set_cold_seg_target_bytes(1024);
        s.txs.input.set_cold_seg_target_bytes(1024);
        let (h, st, ed) = append_blocks(&s, 10, 30);
        heights = h;
        exp_stats = st;
        exp_edges = ed;
        s.flush_for_shutdown(true).unwrap();
    }

    // Roll back segment 2 from Sealed -> Raw in manifest (restoring tail.000001.body from
    // raw bytes) to simulate a crash right after roll_tail_to_raw before background seal published.
    let tx_cold = TxStat::cold_dir(&dir);
    let in_cold = Input::cold_dir(&dir);
    let mut tx_m = ColdManifest::decode(
        &std::fs::read(manifest_path(&tx_cold)).unwrap(),
        TableKind::TxStat,
    )
    .unwrap();
    let mut in_m = ColdManifest::decode(
        &std::fs::read(manifest_path(&in_cold)).unwrap(),
        TableKind::Input,
    )
    .unwrap();
    let tx_last_seg = *tx_m.segments.last().unwrap();
    let in_last_seg = *in_m.segments.last().unwrap();

    // Synthesize frozen raw tail files matching the last segments' exact contents.
    let tx_raw_gen = tx_m.next_tail_gen;
    tx_m.next_tail_gen += 1;
    let tx_raw_path = tx_cold.join(tail_file_name(tx_raw_gen));
    {
        let tf = rbitcoin_store::file::TableFile::create(&tx_raw_path, TableKind::TxStat).unwrap();
        let mut raw = vec![0u8; 16];
        for fk in tx_last_seg.first_fk..=tx_last_seg.last_fk {
            let (cell, _) =
                rbitcoin_store::txstat::pack_cell(&exp_stats[(fk - 1) as usize]).unwrap();
            raw.extend_from_slice(&cell);
        }
        tf.write_at_pwrite(FILE_HEADER_LEN as u64, &raw).unwrap();
        tf.flush().unwrap();
    }
    tx_m.segments.last_mut().unwrap().raw_tail_gen = tx_raw_gen;
    tx_m.write_atomic(&tx_cold).unwrap();
    std::fs::remove_file(tx_cold.join(seg_file_name(tx_last_seg.seg_id))).unwrap();
    std::fs::write(tx_cold.join("seg.999999.zst.tmp"), b"crash-leftover").unwrap();

    let in_raw_gen = in_m.next_tail_gen;
    in_m.next_tail_gen += 1;
    let in_raw_path = in_cold.join(tail_file_name(in_raw_gen));
    {
        let tf = rbitcoin_store::file::TableFile::create(&in_raw_path, TableKind::Input).unwrap();
        let mut raw = Vec::new();
        for fk in in_last_seg.first_fk..=in_last_seg.last_fk {
            for e in &exp_edges[(fk - 1) as usize] {
                raw.extend_from_slice(&e.pack().unwrap());
            }
        }
        tf.write_at_pwrite(FILE_HEADER_LEN as u64, &raw).unwrap();
        tf.flush().unwrap();
    }
    in_m.segments.last_mut().unwrap().raw_tail_gen = in_raw_gen;
    in_m.write_atomic(&in_cold).unwrap();
    std::fs::remove_file(in_cold.join(seg_file_name(in_last_seg.seg_id))).unwrap();

    // Reopen synchronously seals the Raw segments, removes raw tail files + .tmp, and serves all reads.
    let reopened = Store::open_tiny(&dir).unwrap();
    assert!(!tx_raw_path.exists());
    assert!(!in_raw_path.exists());
    assert!(!tx_cold.join("seg.999999.zst.tmp").exists());
    assert!(tx_cold.join(seg_file_name(tx_last_seg.seg_id)).is_file());
    assert!(in_cold.join(seg_file_name(in_last_seg.seg_id)).is_file());

    let total = exp_stats.len() as u64;
    assert_eq!(
        reopened.txs.txstat.get_range(1, total, None).unwrap(),
        exp_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        reopened.txs.input.edges_span(1, total).unwrap(),
        exp_edges.iter().cloned().map(Some).collect::<Vec<_>>()
    );
    let win = read_index_window(&reopened.txs, &heights).unwrap();
    assert_eq!(win.blocks.len(), heights.len());
    drop(reopened);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deferred_tail_reclaim_holds_until_reader_drop_and_invalidates_cache() {
    let dir = tmp_dir("deferred-retire");
    let s = Store::create_tiny(&dir).unwrap();
    s.txs.txstat.set_cold_seg_target_bytes(1024);
    s.txs.input.set_cold_seg_target_bytes(1024);

    // First roll moves gen-0 -> tail.000001.body.
    append_blocks(&s, 6, 30);
    s.txs.finish_pending_cold_seals().unwrap();
    let held_tail = s.txs.txstat.active_tail();
    let held_path = held_tail.file().path().to_path_buf();
    assert!(held_tail.tail_gen() >= 1);
    assert!(held_path.is_file());

    // Populate datadir_bytes_cache and trigger another roll + seal while `held_tail` is pinned.
    *s.datadir_bytes_cache.lock().unwrap() = Some((std::time::Instant::now(), 123_456));
    append_blocks(&s, 8, 30);
    s.txs.finish_pending_cold_seals().unwrap();
    // Tail file must remain live while our Arc snapshot holds it.
    assert!(held_path.is_file());

    // Dropping the last reader snapshot unlinks the retired tail and invalidates datadir_bytes_cache.
    drop(held_tail);
    assert!(!held_path.exists());
    assert!(s.datadir_bytes_cache.lock().unwrap().is_none());

    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn manifest_dir_sync_eio_latches_class_a() {
    let dir = tmp_dir("dir-sync-eio");
    let s = Store::create_tiny(&dir).unwrap();
    s.txs.txstat.set_cold_seg_target_bytes(512);
    s.txs.input.set_cold_seg_target_bytes(512);
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&fired);
    s.txs.on_class_a_failure(move || {
        seen.store(true, Ordering::SeqCst);
    });

    // Fail the first parent-dir fsync when the batch triggers cold roll.
    rbitcoin_store::io_handle::arm_fail_dir_sync_on_thread(1);
    let items: Vec<_> = (1..=100u64).map(|i| make_tx(i, None)).collect();
    let stats: Vec<_> = (1..=100u64).map(make_stat).collect();
    let res = s
        .txs
        .put_full_batch_indexed_with_txstat(&items, false, &stats);
    rbitcoin_store::io_handle::disarm_thread_writes();
    assert!(res.is_err());
    assert!(fired.load(Ordering::SeqCst));
    assert!(s.txs.sync_class_a_data().is_err());

    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn split_datadir_cold_and_missing_meta_wipe_guard() {
    let hot = tmp_dir("split-hot");
    let cold = tmp_dir("split-cold");
    let layout = StoreLayout::tiny(hot.clone()).with_cold_dir(cold.clone());
    {
        let s = Store::create_layout(layout.clone()).unwrap();
        s.txs.txstat.set_cold_seg_target_bytes(1024);
        s.txs.input.set_cold_seg_target_bytes(1024);
        append_blocks(&s, 8, 30);
        s.flush_for_shutdown(true).unwrap();
    }
    assert!(TxStat::cold_dir(&cold).is_dir());
    assert!(Input::cold_dir(&cold).is_dir());
    assert!(!TxStat::cold_dir(&hot).exists());
    assert!(!Input::cold_dir(&hot).exists());

    // Split misplacement: cold dir left in hot dir while missing in cold dir refuses.
    let moved_cold = tmp_dir("split-misplaced");
    std::fs::rename(Input::cold_dir(&cold), Input::cold_dir(&hot)).unwrap();
    assert!(matches!(
        Store::open_layout(layout.clone()),
        Err(StoreError::Layout(_))
    ));
    std::fs::rename(Input::cold_dir(&hot), Input::cold_dir(&cold)).unwrap();

    // Missing meta with only reclaimed RCLM stub / cold catalog must NEVER wipe.
    let wipe_guard = tmp_dir("wipe-guard");
    std::fs::copy(TxStat::body_path(&cold), TxStat::body_path(&wipe_guard)).unwrap();
    assert!(Store::open_or_create_tiny(&wipe_guard).is_err());
    assert!(TxStat::body_path(&wipe_guard).is_file());

    // Partial input: input.cold without input.loc refuses.
    let partial = tmp_dir("partial-input");
    {
        let s = Store::create_tiny(&partial).unwrap();
        s.flush().unwrap();
    }
    std::fs::remove_file(partial.join("input.loc")).unwrap();
    std::fs::remove_file(partial.join("input.off")).unwrap();
    std::fs::remove_file(Input::body_path(&partial)).unwrap();
    std::fs::create_dir_all(Input::cold_dir(&partial)).unwrap();
    assert!(Store::open_tiny(&partial).is_err());

    let _ = std::fs::remove_dir_all(&hot);
    let _ = std::fs::remove_dir_all(&cold);
    let _ = std::fs::remove_dir_all(&moved_cold);
    let _ = std::fs::remove_dir_all(&wipe_guard);
    let _ = std::fs::remove_dir_all(&partial);
}

#[test]
fn fail_closed_truncate_below_cold_end_and_hot_tail_truncate() {
    let dir = tmp_dir("truncate");
    let s = Store::create_tiny(&dir).unwrap();
    s.txs.txstat.set_cold_seg_target_bytes(1024);
    s.txs.input.set_cold_seg_target_bytes(1024);
    let (_, exp_stats, exp_edges) = append_blocks(&s, 8, 30);
    s.txs.finish_pending_cold_seals().unwrap();

    let tx_cold_end = s.txs.txstat.cold_end();
    let in_cold_end = s.txs.input.cold_end();
    assert!(tx_cold_end > 0);
    assert!(in_cold_end > 0);
    let total = exp_stats.len() as u64;

    // Truncate below cold_end fails closed without modifying count.
    assert!(matches!(
        s.txs.txstat.truncate_to_count(tx_cold_end - 1),
        Err(StoreError::Corrupt(_))
    ));
    assert_eq!(s.txs.txstat.count(), total);
    assert!(matches!(
        s.txs.input.truncate_to_count(in_cold_end - 1),
        Err(StoreError::Corrupt(_))
    ));
    assert_eq!(s.txs.input.count(), total);

    // Truncate within hot tail (>= cold_end) succeeds and persists.
    let keep = tx_cold_end.max(in_cold_end);
    s.txs.txstat.truncate_to_count(keep).unwrap();
    s.txs.input.truncate_to_count(keep).unwrap();
    assert_eq!(s.txs.txstat.count(), keep);
    assert_eq!(s.txs.input.count(), keep);
    s.txs.txstat.flush().unwrap();
    s.txs.input.flush().unwrap();
    drop(s);

    let tx2 = TxStat::open(&dir).unwrap();
    let in2 = Input::open(&dir).unwrap();
    assert_eq!(tx2.count(), keep);
    assert_eq!(in2.count(), keep);
    assert_eq!(
        in2.edges_span(1, keep).unwrap(),
        exp_edges[..keep as usize]
            .iter()
            .cloned()
            .map(Some)
            .collect::<Vec<_>>()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn txstat_unstamped_roll_guard_and_cold_write_guards() {
    let dir = tmp_dir("txstat-guards");
    let s = Store::create_tiny(&dir).unwrap();
    s.txs.txstat.set_cold_seg_target_bytes(512);
    s.txs.input.set_cold_seg_target_bytes(1024 * 1024);

    // Extend with an unstamped row -> txstat must skip rolling even past 512 B.
    let items: Vec<_> = (1..=80u64).map(|i| make_tx(i, None)).collect();
    let mut stats: Vec<_> = (1..=80u64).map(make_stat).collect();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[..40], false, &stats[..40])
        .unwrap();
    s.txs.txstat.extend_or_truncate_to(41).unwrap();
    // Stamp back to aligned count 40? Keep row 41 unstamped and push another batch via TxStat directly.
    assert_eq!(s.txs.txstat.cold_end(), 0);
    // Stamp row 41, then append remaining rows so total exceeds 512 B with zero unstamped cells.
    s.txs.txstat.write_row(Fk(41), &stats[40]).unwrap();
    s.txs.txstat.truncate_to_count(40).unwrap();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[40..], false, &stats[40..])
        .unwrap();
    s.txs.finish_pending_cold_seals().unwrap();
    assert!(s.txs.txstat.cold_end() >= 80);

    // Idempotent write_row & write_block_rows on cold segment succeed; mismatched payload fails.
    s.txs.txstat.write_row(Fk(1), &stats[0]).unwrap();
    let mut mismatch = stats[0];
    mismatch.fee_sat += 999;
    assert!(s.txs.txstat.write_row(Fk(1), &mismatch).is_err());

    s.txs
        .txstat
        .write_block_rows(Fk(1), 1, &stats[..10])
        .unwrap();
    stats[0].fee_sat += 1;
    assert!(s
        .txs
        .txstat
        .write_block_rows(Fk(1), 1, &stats[..10])
        .is_err());

    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_cold_open_refusals_non_destructive() {
    let dir = tmp_dir("refusals");
    {
        let s = Store::create_tiny(&dir).unwrap();
        s.txs.txstat.set_cold_seg_target_bytes(1024);
        s.txs.input.set_cold_seg_target_bytes(1024);
        append_blocks(&s, 8, 30);
        s.flush_for_shutdown(true).unwrap();
    }

    // 1. Short input.loc below cold_end refuses WITHOUT modifying input.cold/ or tail.
    let loc_path = dir.join("input.loc");
    let orig_loc = std::fs::read(&loc_path).unwrap();
    let manifest_before = std::fs::read(manifest_path(&Input::cold_dir(&dir))).unwrap();
    std::fs::write(&loc_path, &orig_loc[..FILE_HEADER_LEN + 20]).unwrap();
    assert!(Input::open(&dir).is_err());
    assert_eq!(
        std::fs::read(manifest_path(&Input::cold_dir(&dir))).unwrap(),
        manifest_before
    );
    std::fs::write(&loc_path, &orig_loc).unwrap();

    // 2. Missing txstat.cold/ next to RCLM stub refuses.
    let tx_cold_bak = dir.join("txstat.cold.bak");
    std::fs::rename(TxStat::cold_dir(&dir), &tx_cold_bak).unwrap();
    assert!(TxStat::open(&dir).is_err());
    std::fs::rename(&tx_cold_bak, TxStat::cold_dir(&dir)).unwrap();

    // 3. Missing input.cold/ next to RCLM stub refuses.
    let in_cold_bak = dir.join("input.cold.bak");
    std::fs::rename(Input::cold_dir(&dir), &in_cold_bak).unwrap();
    assert!(Input::open(&dir).is_err());
    std::fs::rename(&in_cold_bak, Input::cold_dir(&dir)).unwrap();

    // 4. Corrupt segment open inside ColdStore refuses cleanly.
    let bad_seg = TxStat::cold_dir(&dir).join(seg_file_name(1));
    let orig_seg = std::fs::read(&bad_seg).unwrap();
    std::fs::write(&bad_seg, b"short").unwrap();
    assert!(ColdSegment::open(
        bad_seg.clone(),
        1,
        TableKind::TxStat,
        ColdCodec::RawBytes,
        1,
        1
    )
    .is_err());
    assert!(TxStat::open(&dir).is_err());
    std::fs::write(&bad_seg, &orig_seg).unwrap();

    // Restored store opens cleanly again.
    let ok = Store::open_tiny(&dir).unwrap();
    assert!(ok.txs.txstat.cold_end() > 0);
    assert!(ok.txs.input.cold_end() > 0);
    drop(ok);
    let _ = std::fs::remove_dir_all(&dir);
}
