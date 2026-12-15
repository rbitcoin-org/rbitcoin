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
use rbitcoin_store::testutil::TempDir;
use rbitcoin_store::tx_table::{InputParent, InputRecord, OutputRecord, TxRecord};
use rbitcoin_store::txstat::{TxStat, TxStatRow, TXSTAT_BODY_HEADER};
use rbitcoin_store::ClassCWrite;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn tmp_dir(tag: &str) -> TempDir {
    TempDir::labeled(&format!("cold-compact-{tag}")).unwrap()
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

fn assert_index_windows_match(s: &Store, heights: &[IndexHeight], exp_edges: &[Vec<InputEdge>]) {
    let win_native = read_index_window(&s.txs, heights).unwrap();
    let win_serial = read_window(&s.txs, heights, &mut Reader::Serial).unwrap();
    assert_eq!(win_native.blocks.len(), heights.len());
    assert_eq!(win_serial.blocks.len(), heights.len());
    let mut flat_idx = 0usize;
    for ((h, bn), bs) in heights
        .iter()
        .zip(&win_native.blocks)
        .zip(&win_serial.blocks)
    {
        assert_eq!(bn.edges.len(), h.n as usize);
        assert_eq!(bn.edges, bs.edges);
        for e in &bn.edges {
            assert_eq!(e, &exp_edges[flat_idx]);
            flat_idx += 1;
        }
    }
    assert_eq!(flat_idx, exp_edges.len());
}

#[test]
fn ibd_roll_and_seal_bounds_raw_tail_and_serves_all_readers() {
    let dir = tmp_dir("ibd-roll");
    let s = Store::create_tiny(&dir).unwrap();
    // 2 KiB segment target so ~800 txs trigger multiple rolls during append.
    s.txs.txstat.set_cold_seg_target_bytes(2048);
    s.txs.input.set_cold_seg_target_bytes(2048);

    let (mut heights, mut exp_stats, mut exp_edges) = append_blocks(&s, 20, 40);
    // Append one short block (< 2 KiB) so active hot tail is non-empty for straddling reads.
    let (h_tail, st_tail, ed_tail) = append_blocks(&s, 1, 10);
    heights.extend(h_tail);
    exp_stats.extend(st_tail);
    exp_edges.extend(ed_tail);
    s.txs.finish_pending_cold_seals().unwrap();

    assert!(s.txs.txstat.cold_segment_count() >= 2 && s.txs.input.cold_segment_count() >= 2);
    assert!(s.txs.txstat.tail_gen() >= 2 && s.txs.input.tail_gen() >= 2);
    // Active raw tails stay bounded (~target) and gen-0 bodies are 24 B RCLM stubs.
    assert!(s.txs.txstat.active_tail().file().logical_len() <= TXSTAT_BODY_HEADER + 4096);
    assert!(s.txs.input.active_tail().file().logical_len() <= FILE_HEADER_LEN as u64 + 4096);
    assert_reclaimed_gen0(&dir);

    let total = exp_stats.len() as u64;
    // Point + range reads across cold, straddling, and hot tail.
    assert_eq!(
        s.txs.txstat.get_range(1, total, None).unwrap(),
        exp_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    for (i, want) in exp_stats.iter().enumerate() {
        let cell = s.txs.txstat.get_cell(Fk(i as u64 + 1)).unwrap();
        assert_eq!(
            rbitcoin_store::txstat::parse_cell(cell).unwrap(),
            rbitcoin_store::txstat::CellParse::Complete(*want)
        );
    }
    assert_eq!(
        s.txs.input.edges_span(1, total).unwrap(),
        exp_edges.iter().cloned().map(Some).collect::<Vec<_>>()
    );
    for (i, want) in exp_edges.iter().enumerate() {
        assert_eq!(
            s.txs.input.edges(Fk(i as u64 + 1)).unwrap().as_deref(),
            Some(want.as_slice())
        );
    }

    // Uncached completion-session index builder (native + serial) on freshly
    // reopened stores BEFORE any edges_span warm-up, AND with a block explicitly
    // straddling the cold -> hot tail boundary.
    s.flush_for_shutdown(true).unwrap();
    drop(s);

    let reopened_native = Store::open_tiny(&dir).unwrap();
    assert_eq!(
        (
            reopened_native.txs.txstat.count(),
            reopened_native.txs.input.count()
        ),
        (total, total)
    );
    let tail_first = reopened_native.txs.input.tail_first_fk();
    assert!(tail_first > 5 && tail_first <= total);
    let straddle = IndexHeight {
        height: heights[0].height,
        header_fk: heights[0].header_fk,
        first: Fk(tail_first - 3),
        n: 6.min((total - (tail_first - 3) + 1) as u32),
        tweaks: false,
    };
    assert!(straddle.first.0 < tail_first);
    assert!(straddle.first.0 + u64::from(straddle.n) > tail_first);
    let start_i = (straddle.first.0 - 1) as usize;
    let straddle_exp = &exp_edges[start_i..start_i + straddle.n as usize];

    // 1. Fresh uncached native read_index_window (straddle FIRST on empty cache, then full range).
    let win_native_straddle = read_index_window(&reopened_native.txs, &[straddle]).unwrap();
    assert_eq!(win_native_straddle.blocks[0].edges, straddle_exp);
    let win_native = read_index_window(&reopened_native.txs, &heights).unwrap();
    assert_eq!(
        win_native
            .blocks
            .iter()
            .flat_map(|b| b.edges.iter())
            .cloned()
            .collect::<Vec<_>>(),
        exp_edges
    );
    drop(reopened_native);

    // 2. Fresh uncached serial read_window (straddle FIRST on empty cache, then full range + span).
    let reopened = Store::open_tiny(&dir).unwrap();
    let win_serial_straddle = read_window(&reopened.txs, &[straddle], &mut Reader::Serial).unwrap();
    assert_eq!(win_serial_straddle.blocks[0].edges, straddle_exp);
    let win_serial = read_window(&reopened.txs, &heights, &mut Reader::Serial).unwrap();
    assert_eq!(
        win_serial
            .blocks
            .iter()
            .flat_map(|b| b.edges.iter())
            .cloned()
            .collect::<Vec<_>>(),
        exp_edges
    );
    assert_eq!(
        reopened.txs.txstat.get_range(1, total, None).unwrap(),
        exp_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        reopened.txs.input.edges_span(1, total).unwrap(),
        exp_edges.iter().cloned().map(Some).collect::<Vec<_>>()
    );
    assert_index_windows_match(&reopened, &heights, &exp_edges);
    assert_index_windows_match(&reopened, &[straddle], straddle_exp);
    drop(reopened);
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

    // 2. Interrupted migration followed by a schema-31 binary appending new blocks
    //    to gen-0: stale *.cold/ is discarded and rebuilt from authoritative gen-0.
    let stale_stash = tmp_dir("stale-stash");
    let stale_tx_cold = stale_stash.join("txstat.cold");
    let stale_in_cold = stale_stash.join("input.cold");
    std::fs::rename(TxStat::cold_dir(&dir), &stale_tx_cold).unwrap();
    std::fs::rename(Input::cold_dir(&dir), &stale_in_cold).unwrap();
    std::fs::write(TxStat::body_path(&dir), &orig_txstat_body).unwrap();
    std::fs::write(Input::body_path(&dir), &orig_input_body).unwrap();
    write_meta_ver(&dir, 31);
    let mut all_stats = exp_stats.clone();
    let mut all_edges = exp_edges.clone();
    {
        // Emulate schema-31 binary appending 3 more blocks onto gen-0 (ignoring *.cold/).
        let s31 = Store::open_tiny(&dir).unwrap();
        let (_, more_stats, more_edges) = append_blocks(&s31, 3, 40);
        all_stats.extend(more_stats);
        all_edges.extend(more_edges);
        s31.flush_for_shutdown(true).unwrap();
    }
    // Restore the stale pre-append *.cold/ catalogs and meta=31, then open with schema 32.
    std::fs::rename(&stale_tx_cold, TxStat::cold_dir(&dir)).unwrap();
    std::fs::rename(&stale_in_cold, Input::cold_dir(&dir)).unwrap();
    write_meta_ver(&dir, 31);
    let resumed = with_cold_seg_target_for_test(2048, || Store::open_tiny(&dir).unwrap());
    let total_all = all_stats.len() as u64;
    assert_eq!(check_meta(&dir).unwrap(), SCHEMA_VERSION);
    assert_reclaimed_gen0(&dir);
    assert_eq!(resumed.txs.txstat.count(), total_all);
    assert_eq!(resumed.txs.input.count(), total_all);
    assert_eq!(
        resumed.txs.txstat.get_range(1, total_all, None).unwrap(),
        all_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        resumed.txs.input.edges_span(1, total_all).unwrap(),
        all_edges.iter().cloned().map(Some).collect::<Vec<_>>()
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

    // Trigger another roll + seal while `held_tail` is pinned, then set
    // datadir_bytes_cache right before dropping `held_tail` so an unrelated
    // retirement during the second append cannot clear it first.
    append_blocks(&s, 8, 30);
    s.txs.finish_pending_cold_seals().unwrap();
    // Tail file must remain live while our Arc snapshot holds it.
    assert!(held_path.is_file());
    *s.datadir_bytes_cache.lock().unwrap() = Some((std::time::Instant::now(), 123_456));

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

    // First roll establishes txstat.cold/ + input.cold/ + class_a.synced.
    let init_items: Vec<_> = (1..=100u64).map(|i| make_tx(i, None)).collect();
    let init_stats: Vec<_> = (1..=100u64).map(make_stat).collect();
    s.txs
        .put_full_batch_indexed_with_txstat(&init_items, false, &init_stats)
        .unwrap();
    s.txs.finish_pending_cold_seals().unwrap();

    // Second roll: skip class_a.synced (1st dir-sync) and tail.000002.body (2nd dir-sync),
    // and fail the 3rd dir-sync which is the atomic manifest rename dir-sync!
    rbitcoin_store::io_handle::arm_fail_dir_sync_after(2, 1);
    let items: Vec<_> = (101..=200u64).map(|i| make_tx(i, None)).collect();
    let stats: Vec<_> = (101..=200u64).map(make_stat).collect();
    let res = s
        .txs
        .put_full_batch_indexed_with_txstat(&items, false, &stats);
    rbitcoin_store::io_handle::disarm_thread_writes();
    assert!(res.is_err());
    assert!(fired.load(Ordering::SeqCst));
    assert!(s.txs.sync_class_a_data().is_err());
    // class_a.synced already landed for row 200 before the manifest dir-sync failed.
    let synced = u64::from_le_bytes(
        std::fs::read(dir.join("class_a.synced"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(synced, 200);

    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn split_datadir_cold_and_missing_meta_wipe_guard() {
    let hot = tmp_dir("split-hot");
    let cold = tmp_dir("split-cold");
    let layout = StoreLayout::tiny(hot.to_path_buf()).with_cold_dir(cold.to_path_buf());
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
fn txstat_cold_unstamped_and_overflow_write_guards() {
    let dir = tmp_dir("txstat-guards");
    let s = Store::create_tiny(&dir).unwrap();
    s.txs.txstat.set_cold_seg_target_bytes(512);
    s.txs.input.set_cold_seg_target_bytes(1024 * 1024);

    // 1. Unstamped [0u8; 8] cells never pin the tail: roll still succeeds and bounds disk.
    let items: Vec<_> = (1..=100u64).map(|i| make_tx(i, None)).collect();
    let mut stats: Vec<_> = (1..=100u64).map(make_stat).collect();
    // Make row 1 wide (overflow tail needed) so we can verify cold overflow mismatch refusal.
    let wide_128 = TxStatRow {
        fee_sat: 1u64 << 35,
        base: 180,
        wit_extra: 128,
    };
    let wide_256 = TxStatRow {
        fee_sat: 1u64 << 35,
        base: 180,
        wit_extra: 256,
    };
    assert_eq!(
        rbitcoin_store::txstat::pack_cell(&wide_128).unwrap().0,
        rbitcoin_store::txstat::pack_cell(&wide_256).unwrap().0,
        "test requires identical 8-byte cells with different overflow tails"
    );
    s.txs
        .put_full_batch_indexed_with_txstat(&items[..20], false, &stats[..20])
        .unwrap();
    // Stamp block 1 (fk 1..=10) with wide_128 + overflow blob before rolling.
    stats[0] = wide_128;
    s.txs
        .txstat
        .write_block_rows(Fk(1), 1, &stats[..10])
        .unwrap();
    // Leave rows fk=20 and fk=25 unstamped ([0u8; 8]) in the active tail before rolling;
    // rolling must still proceed and bound disk.
    s.txs
        .put_full_batch_indexed_with_txstat(&items[20..30], false, &stats[20..30])
        .unwrap();
    s.txs
        .txstat
        .active_tail()
        .file()
        .write_at_pwrite(TXSTAT_BODY_HEADER + 19 * 8, &[0u8; 8])
        .unwrap();
    s.txs
        .txstat
        .active_tail()
        .file()
        .write_at_pwrite(TXSTAT_BODY_HEADER + 24 * 8, &[0u8; 8])
        .unwrap();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[30..], false, &stats[30..])
        .unwrap();
    s.txs.finish_pending_cold_seals().unwrap();
    assert!(s.txs.txstat.cold_end() >= 80);

    // 2. Idempotent write_row & write_block_rows on stamped cold cells succeed;
    //    mismatched cell OR mismatched overflow tail fails closed!
    s.txs.txstat.write_row(Fk(2), &stats[1]).unwrap();
    let mut mismatch = stats[1];
    mismatch.fee_sat += 999;
    assert!(s.txs.txstat.write_row(Fk(2), &mismatch).is_err());

    // Exact same cold block + overflow is idempotent.
    s.txs
        .txstat
        .write_block_rows(Fk(1), 1, &stats[..10])
        .unwrap();
    // Same 8-byte cell, DIFFERENT overflow tail -> MUST refuse and preserve wide_128!
    let mut bad_ovf_rows = stats[..10].to_vec();
    bad_ovf_rows[0] = wide_256;
    assert!(s
        .txs
        .txstat
        .write_block_rows(Fk(1), 1, &bad_ovf_rows)
        .is_err());
    let blob = s.txs.txstat.header_blob(Fk(1)).unwrap();
    assert_eq!(
        s.txs.txstat.get_row_merged(Fk(1), 1, &blob).unwrap(),
        Some(wide_128)
    );

    // 3. Missing OR malformed/truncated-ULEB overflow tail on a cold block can be repaired cleanly.
    s.txs.txstat.put_header_blob(Fk(1), &[]).unwrap();
    assert_eq!(s.txs.txstat.get_row_merged(Fk(1), 1, &[]).unwrap(), None);
    s.txs
        .txstat
        .write_block_rows(Fk(1), 1, &stats[..10])
        .unwrap();
    let repaired = s.txs.txstat.header_blob(Fk(1)).unwrap();
    assert_eq!(
        s.txs.txstat.get_row_merged(Fk(1), 1, &repaired).unwrap(),
        Some(wide_128)
    );
    // Syntactically valid overflow blob whose per-row ULEB128 tail is truncated ([0x80]):
    // `merge_tail` returns None so repair MUST succeed and restore wide_128.
    let truncated_uleb_blob =
        rbitcoin_store::txstat::encode_ovf_blob(&[(0u16, vec![0x80u8])]).unwrap();
    s.txs
        .txstat
        .put_header_blob(Fk(1), &truncated_uleb_blob)
        .unwrap();
    assert_eq!(
        s.txs
            .txstat
            .get_row_merged(Fk(1), 1, &truncated_uleb_blob)
            .unwrap(),
        None
    );
    s.txs
        .txstat
        .write_block_rows(Fk(1), 1, &stats[..10])
        .unwrap();
    let repaired2 = s.txs.txstat.header_blob(Fk(1)).unwrap();
    assert_eq!(
        s.txs.txstat.get_row_merged(Fk(1), 1, &repaired2).unwrap(),
        Some(wide_128)
    );

    // 4. Lazy stamping of unstamped cold cells (both write_row on fk=20 and
    //    write_block_rows with overflow on fk=25) durably replaces the sealed
    //    segment, retires the old segment file, and persists across reopen!
    let tx_cold = TxStat::cold_dir(&dir);
    let m_before = ColdManifest::decode(
        &std::fs::read(manifest_path(&tx_cold)).unwrap(),
        TableKind::TxStat,
    )
    .unwrap();
    let old_seg_20 = m_before
        .segments
        .iter()
        .find(|e| e.first_fk <= 20 && 20 <= e.last_fk)
        .unwrap()
        .seg_id;
    assert_eq!(s.txs.txstat.get_cell(Fk(20)).unwrap(), [0u8; 8]);
    assert_eq!(s.txs.txstat.get_cell(Fk(25)).unwrap(), [0u8; 8]);

    s.txs.txstat.write_row(Fk(20), &stats[19]).unwrap();
    assert_eq!(
        rbitcoin_store::txstat::parse_cell(s.txs.txstat.get_cell(Fk(20)).unwrap()).unwrap(),
        rbitcoin_store::txstat::CellParse::Complete(stats[19])
    );
    // Replaced segment file was retired/unlinked immediately (no pinned readers).
    assert!(!tx_cold.join(seg_file_name(old_seg_20)).exists());

    // Once stamped, a conflicting write_row on fk=20 must fail closed.
    let mut conflict20 = stats[19];
    conflict20.fee_sat += 777;
    assert!(s.txs.txstat.write_row(Fk(20), &conflict20).is_err());

    // Lazy-stamp unstamped cold fk=25 with an overflow row via write_block_rows.
    s.txs
        .txstat
        .write_block_rows(Fk(2), 25, &[wide_128])
        .unwrap();
    let blob25 = s.txs.txstat.header_blob(Fk(2)).unwrap();
    assert_eq!(
        s.txs.txstat.get_row_merged(Fk(25), 25, &blob25).unwrap(),
        Some(wide_128)
    );

    s.flush_for_shutdown(true).unwrap();
    drop(s);

    // Reopen and verify both lazy-stamped cold cells persist durably!
    let reopened = Store::open_tiny(&dir).unwrap();
    assert_eq!(
        rbitcoin_store::txstat::parse_cell(reopened.txs.txstat.get_cell(Fk(20)).unwrap()).unwrap(),
        rbitcoin_store::txstat::CellParse::Complete(stats[19])
    );
    let reopened_blob25 = reopened.txs.txstat.header_blob(Fk(2)).unwrap();
    assert_eq!(
        reopened
            .txs
            .txstat
            .get_row_merged(Fk(25), 25, &reopened_blob25)
            .unwrap(),
        Some(wide_128)
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(debug_assertions)]
#[test]
fn damaged_input_loc_across_checkpoint_refuses_seal_and_migration() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    let dir = tmp_dir("bad-loc-cp");
    {
        let s = Store::create_tiny(&dir).unwrap();
        // 2,048 single-edge rows cross 2 full 1024-row input.off checkpoints.
        append_blocks(&s, 32, 64);
        assert_eq!(s.txs.input.count(), 2048);
        s.flush_for_shutdown(true).unwrap();
    }
    // Corrupt input.loc slot for fk=10 (1 -> 0) without touching input.off checkpoints.
    let loc_path = dir.join("input.loc");
    let mut loc = std::fs::read(&loc_path).unwrap();
    let slot_off = FILE_HEADER_LEN + 9 * 2;
    assert_ne!(&loc[slot_off..slot_off + 2], &[0, 0]);
    loc[slot_off..slot_off + 2].copy_from_slice(&[0, 0]);
    std::fs::write(&loc_path, &loc).unwrap();

    // Schema 31->32 migration MUST refuse rather than shifting edges across checkpoint 1024.
    write_meta_ver(&dir, 31);
    let mig_err = with_cold_seg_target_for_test(4096, || Store::open_tiny(&dir));
    assert!(matches!(mig_err, Err(StoreError::Corrupt(_))));

    // Opening at Schema 32 ALSO refuses immediately on open-time checkpoint validation!
    write_meta_ver(&dir, SCHEMA_VERSION);
    assert!(matches!(
        Store::open_tiny(&dir),
        Err(StoreError::Corrupt(_))
    ));
    // And corrupting input.loc after a clean open MUST refuse during IBD roll too.
    loc[slot_off..slot_off + 2].copy_from_slice(&2u16.to_le_bytes());
    std::fs::write(&loc_path, &loc).unwrap();
    let s = Store::open_tiny(&dir).unwrap();
    s.txs.input.set_cold_seg_target_bytes(4096);
    s.txs
        .input
        .loc
        .write_at_pwrite(slot_off as u64, &[0, 0])
        .unwrap();
    let items = vec![make_tx(2049, None)];
    let stats = vec![make_stat(2049)];
    let roll_err = s
        .txs
        .put_full_batch_indexed_with_txstat(&items, false, &stats);
    assert!(matches!(roll_err, Err(StoreError::Corrupt(_))));
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);

    // 2. Mid-window damaged-locator migration: 1,024 single-edge rows (8,192 B),
    //    target 6,144 B -> last planned segment ends at row 768 (partway through
    //    the 1,024-row checkpoint window). Corrupting fk=10 (1 -> 0) MUST STILL
    //    be detected before publishing or reclaiming gen-0!
    let mid_dir = tmp_dir("bad-loc-mid-window");
    {
        let s = Store::create_tiny(&mid_dir).unwrap();
        let items: Vec<_> = (1..=1024u64).map(|i| make_tx(i, None)).collect();
        let stats: Vec<_> = (1..=1024u64).map(make_stat).collect();
        let fks = s
            .txs
            .put_full_batch_indexed_with_txstat(&items, true, &stats)
            .unwrap();
        let w = ClassCWrite::for_test();
        let hdr = make_header(Fk::NULL, [0u8; 32], 0);
        let hfk = s.put_header(&hdr).unwrap();
        s.header_txs
            .put_range(&w, hfk, fks[0], fks.len() as u32)
            .unwrap();
        s.confirmed.set(&w, Height(0), hfk).unwrap();
        s.strong_tx
            .set_strong_range(&w, fks[0], fks.len() as u32, hfk)
            .unwrap();
        assert_eq!(s.txs.input.count(), 1024);
        s.flush_for_shutdown(true).unwrap();
    }
    let mid_loc_path = mid_dir.join("input.loc");
    let mut mid_loc = std::fs::read(&mid_loc_path).unwrap();
    let slot10 = FILE_HEADER_LEN + 9 * 2;
    assert_eq!(&mid_loc[slot10..slot10 + 2], &1u16.to_le_bytes());
    mid_loc[slot10..slot10 + 2].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(&mid_loc_path, &mid_loc).unwrap();
    write_meta_ver(&mid_dir, 31);
    let mid_err = with_cold_seg_target_for_test(6144, || Store::open_tiny(&mid_dir));
    assert!(matches!(mid_err, Err(StoreError::Corrupt(_))));
    assert!(
        std::fs::metadata(Input::body_path(&mid_dir)).unwrap().len() > RECLAIMED_STUB_LEN as u64,
        "failed migration must never reclaim gen-0"
    );
    let _ = std::fs::remove_dir_all(&mid_dir);

    // 3. Post-checkpoint decreased locator on an unsealed ColdSeg::Raw segment:
    //    reopen/retry MUST derive expected raw end from the raw file length
    //    (not from input.loc) and reject rather than discarding trailing edges!
    let raw_dir = tmp_dir("bad-loc-raw-retry");
    {
        let s = Store::create_tiny(&raw_dir).unwrap();
        s.txs.txstat.set_cold_seg_target_bytes(1024 * 1024);
        s.txs.input.set_cold_seg_target_bytes(9000);
        let in_cold = Input::cold_dir(&raw_dir);
        rbitcoin_store::cold_seg::ensure_manifest_initialized(
            &in_cold,
            &ColdManifest::empty(TableKind::Input, FILE_HEADER_LEN as u64),
        )
        .unwrap();
        // Block seg.000001.zst.tmp so the 1,200-row rolled segment remains Raw.
        std::fs::create_dir_all(in_cold.join(format!("{}.tmp", seg_file_name(1)))).unwrap();
        let items: Vec<_> = (1..=1200u64).map(|i| make_tx(i, None)).collect();
        let stats: Vec<_> = (1..=1200u64).map(make_stat).collect();
        let fks = s
            .txs
            .put_full_batch_indexed_with_txstat(&items, true, &stats)
            .unwrap();
        let w = ClassCWrite::for_test();
        let hdr = make_header(Fk::NULL, [0u8; 32], 0);
        let hfk = s.put_header(&hdr).unwrap();
        s.header_txs
            .put_range(&w, hfk, fks[0], fks.len() as u32)
            .unwrap();
        s.confirmed.set(&w, Height(0), hfk).unwrap();
        s.strong_tx
            .set_strong_range(&w, fks[0], fks.len() as u32, hfk)
            .unwrap();
        assert_eq!(s.txs.input.cold_end(), 1200);
        s.flush_for_shutdown(true).unwrap();
    }
    // Remove blocker and corrupt fk=1100 (past checkpoint 1024, inside Raw seg 1..=1200) 1 -> 0.
    std::fs::remove_dir_all(Input::cold_dir(&raw_dir).join(format!("{}.tmp", seg_file_name(1))))
        .unwrap();
    let raw_loc_path = raw_dir.join("input.loc");
    let mut raw_loc = std::fs::read(&raw_loc_path).unwrap();
    let slot1100 = FILE_HEADER_LEN + 1099 * 2;
    assert_eq!(&raw_loc[slot1100..slot1100 + 2], &1u16.to_le_bytes());
    raw_loc[slot1100..slot1100 + 2].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(&raw_loc_path, &raw_loc).unwrap();
    assert!(matches!(
        Store::open_tiny(&raw_dir),
        Err(StoreError::Corrupt(_))
    ));
    let _ = std::fs::remove_dir_all(&raw_dir);
}

#[cfg(debug_assertions)]
#[test]
fn post_checkpoint_damaged_loc_and_skew_migration() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    // 1. Post-checkpoint decreased locator on Schema 31->32 migration: 1,200
    //    rows (20 blocks x 60 txs), FK 1105 decreased 2 -> 1 (past final
    //    checkpoint 1024), target 9,000 B. Migration MUST refuse on BOTH
    //    attempt 1 AND attempt 2 without shrinking or reclaiming gen-0!
    let post_cp_dir = tmp_dir("bad-loc-post-cp-mig");
    {
        let s = Store::create_tiny(&post_cp_dir).unwrap();
        append_blocks(&s, 20, 60);
        assert_eq!(s.txs.input.count(), 1200);
        s.flush_for_shutdown(true).unwrap();
    }
    let orig_logical_len =
        rbitcoin_store::file::TableFile::open(Input::body_path(&post_cp_dir), TableKind::Input)
            .unwrap()
            .logical_len();
    let post_loc_path = post_cp_dir.join("input.loc");
    let mut post_loc = std::fs::read(&post_loc_path).unwrap();
    let slot1105 = FILE_HEADER_LEN + 1104 * 2;
    assert_eq!(&post_loc[slot1105..slot1105 + 2], &2u16.to_le_bytes());
    post_loc[slot1105..slot1105 + 2].copy_from_slice(&1u16.to_le_bytes());
    std::fs::write(&post_loc_path, &post_loc).unwrap();
    write_meta_ver(&post_cp_dir, 31);
    let err1 = with_cold_seg_target_for_test(9000, || Store::open_tiny(&post_cp_dir));
    assert!(matches!(err1, Err(StoreError::Corrupt(_))));
    assert_eq!(
        rbitcoin_store::file::TableFile::open(Input::body_path(&post_cp_dir), TableKind::Input)
            .unwrap()
            .logical_len(),
        orig_logical_len,
        "failed migration must not shrink gen-0 input.body logical_len"
    );
    let err2 = with_cold_seg_target_for_test(9000, || Store::open_tiny(&post_cp_dir));
    assert!(matches!(err2, Err(StoreError::Corrupt(_))));

    // 1b. Same damaged locator right AT the migration threshold (where damaged
    //     total_raw drops 8 B below target): MUST STILL refuse before shrinking!
    let exact_target = orig_logical_len - FILE_HEADER_LEN as u64;
    let err_thresh = with_cold_seg_target_for_test(exact_target, || Store::open_tiny(&post_cp_dir));
    assert!(matches!(err_thresh, Err(StoreError::Corrupt(_))));
    assert_eq!(
        rbitcoin_store::file::TableFile::open(Input::body_path(&post_cp_dir), TableKind::Input)
            .unwrap()
            .logical_len(),
        orig_logical_len
    );

    // 1c. Same damaged locator WITH an extra unpublished input.loc row
    //     (durable < full) AND unrelated txid.body skew: MUST STILL refuse
    //     without changing input.body logical_len!
    {
        let loc_tf =
            rbitcoin_store::file::TableFile::open(&post_loc_path, TableKind::InputLoc).unwrap();
        let llen = loc_tf.logical_len();
        loc_tf.write_at(llen, &10u16.to_le_bytes()).unwrap();
        loc_tf.flush().unwrap();
        let txid_tf = rbitcoin_store::file::TableFile::open(
            post_cp_dir.join("txid.body"),
            TableKind::TxidBody,
        )
        .unwrap();
        let len = txid_tf.logical_len();
        txid_tf.write_at(len, &[0x42u8; 32]).unwrap();
        txid_tf.flush().unwrap();
    }
    let err_skew = with_cold_seg_target_for_test(9000, || Store::open_tiny(&post_cp_dir));
    assert!(matches!(err_skew, Err(StoreError::Corrupt(_))));
    assert_eq!(
        rbitcoin_store::file::TableFile::open(Input::body_path(&post_cp_dir), TableKind::Input)
            .unwrap()
            .logical_len(),
        orig_logical_len,
        "durable < full refusal must not mutate input.body logical_len"
    );
    let _ = std::fs::remove_dir_all(&post_cp_dir);

    // 2. Schema 32 reopen with damaged active-tail locator (cold_end = 1020,
    //    count = 1200, FK 1105 decreased 2 -> 1): MUST refuse on open BEFORE
    //    shrinking the active tail or sealing shifted edges!
    let s32_dir = tmp_dir("bad-loc-s32-reopen");
    {
        let s = Store::create_tiny(&s32_dir).unwrap();
        s.txs.txstat.set_cold_seg_target_bytes(1024 * 1024);
        s.txs.input.set_cold_seg_target_bytes(16_000);
        append_blocks(&s, 20, 60);
        assert_eq!(s.txs.input.count(), 1200);
        assert!(s.txs.input.cold_end() > 0 && s.txs.input.cold_end() <= 1080);
        s.flush_for_shutdown(true).unwrap();
    }
    let s32_loc_path = s32_dir.join("input.loc");
    let mut s32_loc = std::fs::read(&s32_loc_path).unwrap();
    assert_eq!(&s32_loc[slot1105..slot1105 + 2], &2u16.to_le_bytes());
    s32_loc[slot1105..slot1105 + 2].copy_from_slice(&1u16.to_le_bytes());
    std::fs::write(&s32_loc_path, &s32_loc).unwrap();
    assert!(matches!(
        Store::open_tiny(&s32_dir),
        Err(StoreError::Corrupt(_))
    ));
    let _ = std::fs::remove_dir_all(&s32_dir);
}

#[cfg(debug_assertions)]
#[test]
fn body_only_and_retried_crash_skew_migration_succeeds() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    // 1. Legitimate body-only crash skew on Schema 31 (input.body alone has +8
    //    unpublished bytes, input.loc intact) migrates cleanly to Schema 32!
    let body_only_dir = tmp_dir("mig-body-only-skew");
    let exp_bo_edges;
    {
        let s = Store::create_tiny(&body_only_dir).unwrap();
        let (_, _, ed) = append_blocks(&s, 20, 60);
        exp_bo_edges = ed;
        s.flush_for_shutdown(true).unwrap();
    }
    {
        let body_tf = rbitcoin_store::file::TableFile::open(
            Input::body_path(&body_only_dir),
            TableKind::Input,
        )
        .unwrap();
        let blen = body_tf.logical_len();
        body_tf.write_at(blen, &[0u8; 8]).unwrap();
        body_tf.flush().unwrap();
    }
    write_meta_ver(&body_only_dir, 31);
    let mig_bo = with_cold_seg_target_for_test(9000, || Store::open_tiny(&body_only_dir).unwrap());
    assert_eq!(check_meta(&body_only_dir).unwrap(), SCHEMA_VERSION);
    assert_reclaimed_gen0(&body_only_dir);
    assert_eq!(
        mig_bo.txs.input.edges_span(1, 1200).unwrap(),
        exp_bo_edges.into_iter().map(Some).collect::<Vec<_>>()
    );
    drop(mig_bo);
    let _ = std::fs::remove_dir_all(&body_only_dir);

    // 2. Retried interrupted crash-skew upgrade (txid.body + input.body ahead):
    //    attempt 1 repairs skew & trims input.body, fails mid-migration (e.g.
    //    read-only dir), and attempt 2 MUST still succeed cleanly!
    let skew_dir = tmp_dir("mig-skew-tail");
    let exp_skew_edges;
    {
        let s = Store::create_tiny(&skew_dir).unwrap();
        let (_, _, ed) = append_blocks(&s, 20, 60);
        exp_skew_edges = ed;
        s.flush_for_shutdown(true).unwrap();
    }
    {
        let txid_tf =
            rbitcoin_store::file::TableFile::open(skew_dir.join("txid.body"), TableKind::TxidBody)
                .unwrap();
        let len = txid_tf.logical_len();
        txid_tf.write_at(len, &[0x42u8; 32]).unwrap();
        txid_tf.flush().unwrap();
        let body_tf =
            rbitcoin_store::file::TableFile::open(Input::body_path(&skew_dir), TableKind::Input)
                .unwrap();
        let blen = body_tf.logical_len();
        body_tf.write_at(blen, &[0u8; 8]).unwrap();
        body_tf.flush().unwrap();
    }
    write_meta_ver(&skew_dir, 31);
    // Inject a deterministic migration dir-sync failure without relying on
    // directory permissions (works even under root/CAP_DAC_OVERRIDE).
    #[cfg(all(unix, debug_assertions))]
    {
        rbitcoin_store::io_handle::arm_fail_dir_sync_after(0, 1);
        let fail_first = with_cold_seg_target_for_test(9000, || Store::open_tiny(&skew_dir));
        rbitcoin_store::io_handle::disarm_thread_writes();
        assert!(fail_first.is_err());
        // Skew repair persisted and meta stayed at 31 before retry.
        assert_eq!(check_meta(&skew_dir).unwrap(), 31);
        assert_eq!(
            rbitcoin_store::file::TableFile::open(skew_dir.join("txid.body"), TableKind::TxidBody)
                .unwrap()
                .data_len()
                / 32,
            1200
        );
    }
    let migrated_skew =
        with_cold_seg_target_for_test(9000, || Store::open_tiny(&skew_dir).unwrap());
    assert_eq!(check_meta(&skew_dir).unwrap(), SCHEMA_VERSION);
    assert_reclaimed_gen0(&skew_dir);
    assert_eq!(migrated_skew.txs.input.count(), 1200);
    assert_eq!(
        migrated_skew.txs.input.edges_span(1, 1200).unwrap(),
        exp_skew_edges.into_iter().map(Some).collect::<Vec<_>>()
    );
    drop(migrated_skew);
    let _ = std::fs::remove_dir_all(&skew_dir);
}

#[cfg(debug_assertions)]
#[test]
fn pruned_store_body_only_crash_and_checkpoint_capped_migration() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    // A pruned (`--prune-seqsigwit`) Schema 31 store with 1,200 rows and +8
    // unpublished bytes on `input.body` recovers cleanly AND caps migrated
    // sealed segments at checkpoint 1,024 (never sealing uncheckpointed rows).
    let dir = tmp_dir("pruned-mig-body-only");
    let exp_edges;
    {
        let s = Store::create_tiny(&dir).unwrap();
        let (_, _, ed) = append_blocks(&s, 20, 60);
        exp_edges = ed;
        s.set_prune_seqsigwit_mode(true);
        std::fs::write(dir.join("seqsigwit.prune"), b"1").unwrap();
        s.txs.cut_seqsigwit_stem_to_header().unwrap();
        s.flush_for_shutdown(true).unwrap();
    }
    // Append 8 unpublished bytes to gen-0 input.body alone.
    {
        let body_tf =
            rbitcoin_store::file::TableFile::open(Input::body_path(&dir), TableKind::Input)
                .unwrap();
        let blen = body_tf.logical_len();
        body_tf.write_at(blen, &[0u8; 8]).unwrap();
        body_tf.flush().unwrap();
    }
    write_meta_ver(&dir, 31);
    let migrated = with_cold_seg_target_for_test(9000, || Store::open_tiny(&dir).unwrap());
    assert_eq!(check_meta(&dir).unwrap(), SCHEMA_VERSION);
    assert_reclaimed_gen0(&dir);
    assert_eq!(
        migrated.txs.input.cold_end(),
        1024,
        "pruned migration must seal through checkpoint 1024 and leave 1025..=1200 in tail"
    );
    let expected: Vec<_> = exp_edges.into_iter().map(Some).collect();
    assert_eq!(migrated.txs.input.edges_span(1, 1200).unwrap(), expected);
    // Immediate shutdown (even with a target smaller than the uncheckpointed
    // 1025..=1200 suffix) must preserve the unverified suffix unsealed.
    migrated.txs.input.set_cold_seg_target_bytes(1024);
    migrated.flush_for_shutdown(true).unwrap();
    assert_eq!(
        migrated.txs.input.cold_end(),
        1024,
        "shutdown must not seal the uncheckpointed pruned suffix"
    );
    drop(migrated);
    let reopened = with_cold_seg_target_for_test(1024, || Store::open_tiny(&dir).unwrap());
    assert_eq!(reopened.txs.input.cold_end(), 1024);
    assert_eq!(reopened.txs.input.edges_span(1, 1200).unwrap(), expected);
    reopened.flush_for_shutdown(true).unwrap();
    assert_eq!(reopened.txs.input.cold_end(), 1024);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn standalone_tx_table_open_skew_refusal_preserves_input_lengths() {
    use rbitcoin_store::file::TableFile;

    // Standalone `TxTable::open` (`named = None`) with `input` leading other
    // stems AND a damaged `input.loc` slot must refuse without trimming
    // `input.loc`, `input.off`, or `input.body` on disk.
    let dir = tmp_dir("standalone-skew-refusal");
    {
        let s = Store::create_tiny(&dir).unwrap();
        append_blocks(&s, 1, 10);
        s.flush_for_shutdown(true).unwrap();
    }
    // Truncate create_loc / txid.body / seqsigwit_loc to 9 rows so `input`
    // leads by 1 row (triggering `repair_class_a_count_skew` under `named = None`).
    {
        let t = rbitcoin_store::tx_table::TxTable::open_tiny(&dir).unwrap();
        t.create_loc.truncate_to_count(9).unwrap();
        t.txids.truncate_to_count(9).unwrap();
        t.seqsigwit_loc.truncate_to_count(9).unwrap();
        t.flush().unwrap();
    }
    // Damage `input.loc` slot 5 (within the kept 1..=9 prefix) from 2 -> 1.
    {
        let loc_tf = TableFile::open(dir.join("input.loc"), TableKind::InputLoc).unwrap();
        loc_tf
            .write_at(FILE_HEADER_LEN as u64 + 4 * 2, &1u16.to_le_bytes())
            .unwrap();
        loc_tf.flush().unwrap();
    }
    let loc_len_before = TableFile::open(dir.join("input.loc"), TableKind::InputLoc)
        .unwrap()
        .logical_len();
    let off_len_before = TableFile::open(dir.join("input.off"), TableKind::ArrayLink)
        .unwrap()
        .logical_len();
    let body_len_before = TableFile::open(Input::body_path(&dir), TableKind::Input)
        .unwrap()
        .logical_len();

    let err = rbitcoin_store::tx_table::TxTable::open_tiny(&dir)
        .err()
        .expect("standalone TxTable::open must refuse damaged input.loc even when input leads");
    assert!(
        err.to_string()
            .contains("input locator does not match seqsigwit input count"),
        "unexpected refusal error: {err}"
    );
    assert_eq!(
        TableFile::open(dir.join("input.loc"), TableKind::InputLoc)
            .unwrap()
            .logical_len(),
        loc_len_before,
        "standalone skew refusal must not trim input.loc logical_len"
    );
    assert_eq!(
        TableFile::open(dir.join("input.off"), TableKind::ArrayLink)
            .unwrap()
            .logical_len(),
        off_len_before,
        "standalone skew refusal must not trim input.off logical_len"
    );
    assert_eq!(
        TableFile::open(Input::body_path(&dir), TableKind::Input)
            .unwrap()
            .logical_len(),
        body_len_before,
        "standalone skew refusal must not trim input.body logical_len"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn single_batch_overshoot_folds_final_sliver() {
    // A normal IBD batch that overshoots the roll target by < 0.5x must seal
    // into one segment rather than emitting a full segment plus a tiny sliver.
    let dir = tmp_dir("sliver-fold");
    let exp_stats;
    let exp_edges;
    {
        let s = Store::create_tiny(&dir).unwrap();
        // 1 block of 140 txs -> txstat ~1,120 B (> 1024, < 1536), input ~2,240 B (> 2048, < 3072).
        s.txs.txstat.set_cold_seg_target_bytes(1024);
        s.txs.input.set_cold_seg_target_bytes(2048);
        let (_, st, ed) = append_blocks(&s, 1, 140);
        exp_stats = st;
        exp_edges = ed;
        s.flush_for_shutdown(true).unwrap();
        assert_eq!(
            s.txs.txstat.cold_segment_count(),
            1,
            "txstat overshoot < 1.5x must fold into 1 segment"
        );
        assert_eq!(
            s.txs.input.cold_segment_count(),
            1,
            "input overshoot < 1.5x must fold into 1 segment"
        );
    }
    let reopened = Store::open_tiny(&dir).unwrap();
    assert_eq!(reopened.txs.txstat.cold_segment_count(), 1);
    assert_eq!(reopened.txs.input.cold_segment_count(), 1);
    assert_eq!(
        reopened.txs.txstat.get_range(1, 140, None).unwrap(),
        exp_stats.into_iter().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        reopened.txs.input.edges_span(1, 140).unwrap(),
        exp_edges.into_iter().map(Some).collect::<Vec<_>>()
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

fn manifest_raw_count(cold_dir: &Path, kind: TableKind) -> (ColdManifest, usize) {
    let m = ColdManifest::decode(&std::fs::read(manifest_path(cold_dir)).unwrap(), kind).unwrap();
    let raw = m.segments.iter().filter(|e| e.raw_tail_gen != 0).count();
    (m, raw)
}

fn assert_bounded_sealed_recovery(
    dir: &Path,
    all_stats: &[TxStatRow],
    all_edges: &[Vec<InputEdge>],
) {
    let tx_cold = TxStat::cold_dir(dir);
    let in_cold = Input::cold_dir(dir);
    assert!(tx_cold.join(seg_file_name(1)).is_file());
    assert!(tx_cold.join(seg_file_name(2)).is_file());
    assert!(in_cold.join(seg_file_name(1)).is_file());
    assert!(in_cold.join(seg_file_name(2)).is_file());
    let (tx_m, tx_raw) = manifest_raw_count(&tx_cold, TableKind::TxStat);
    let (in_m, in_raw) = manifest_raw_count(&in_cold, TableKind::Input);
    assert_eq!((tx_raw, in_raw), (0, 0));
    assert!(tx_m.segments.len() >= 5);
    assert!(in_m.segments.len() >= 5);
    for seg in &tx_m.segments {
        let seg_bytes = (seg.last_fk - seg.first_fk + 1) * 8;
        assert!(
            seg_bytes < 512 + 256,
            "seg {} exceeded 1.5x target ({seg_bytes} B)",
            seg.seg_id
        );
    }
    let reopened = Store::open_tiny(dir).unwrap();
    assert_eq!(
        reopened
            .txs
            .txstat
            .get_range(1, all_stats.len() as u64, None)
            .unwrap(),
        all_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        reopened
            .txs
            .input
            .edges_span(1, all_edges.len() as u64)
            .unwrap(),
        all_edges.iter().cloned().map(Some).collect::<Vec<_>>()
    );
}

#[test]
fn failed_background_seal_does_not_break_append_or_flush_and_retries() {
    let dir = tmp_dir("bg-seal-fail");
    let s = Store::create_tiny(&dir).unwrap();
    s.txs.txstat.set_cold_seg_target_bytes(512);
    s.txs.input.set_cold_seg_target_bytes(512);

    // Block seg.000001.zst.tmp creation in txstat.cold/ by pre-creating a directory at that name
    // after initializing an empty manifest so the roll succeeds while background compression fails.
    let tx_cold = TxStat::cold_dir(&dir);
    rbitcoin_store::cold_seg::ensure_manifest_initialized(
        &tx_cold,
        &ColdManifest::empty(TableKind::TxStat, TXSTAT_BODY_HEADER),
    )
    .unwrap();
    let blocker = tx_cold.join(format!("{}.tmp", seg_file_name(1)));
    let blocker2 = tx_cold.join(format!("{}.tmp", seg_file_name(2)));
    std::fs::create_dir_all(&blocker).unwrap();
    std::fs::create_dir_all(&blocker2).unwrap();

    let in_cold = Input::cold_dir(&dir);
    rbitcoin_store::cold_seg::ensure_manifest_initialized(
        &in_cold,
        &ColdManifest::empty(TableKind::Input, FILE_HEADER_LEN as u64),
    )
    .unwrap();
    let in_blocker = in_cold.join(format!("{}.tmp", seg_file_name(1)));
    let in_blocker2 = in_cold.join(format!("{}.tmp", seg_file_name(2)));
    std::fs::create_dir_all(&in_blocker).unwrap();
    std::fs::create_dir_all(&in_blocker2).unwrap();

    // Batch 1 triggers roll 1 (stays Raw), batch 2 triggers roll 2 (stays Raw),
    // batches 3..10 cross many targets while both blockers hold -> backlog MUST
    // stay capped at MAX_UNSEALED_RAW_SEGS (2) while active tail grows, then
    // recovery seals seg 1, seg 2, AND splits the oversized active tail into
    // bounded <= 512 B chunks!
    #[cfg(debug_assertions)]
    let backoff_t0 = std::time::Instant::now();
    let (h1, exp1, ed1) = append_blocks(&s, 4, 25);
    let (h2, exp2, ed2) = append_blocks(&s, 4, 25);
    let (h3, exp3, ed3) = append_blocks(&s, 10, 25);
    let (h4, exp4, ed4) = append_blocks(&s, 1, 10);
    s.txs.flush().unwrap();
    s.txs.sync_class_a_data().unwrap();
    // Segments 1 and 2 stayed Raw (no seg.000001/2.zst yet), unsealed Raw count <= 2!
    assert!(!tx_cold.join(seg_file_name(1)).exists());
    assert!(!in_cold.join(seg_file_name(1)).exists());
    let (_, tx_raw_cnt) = manifest_raw_count(&tx_cold, TableKind::TxStat);
    let (_, in_raw_cnt) = manifest_raw_count(&in_cold, TableKind::Input);
    assert_eq!(tx_raw_cnt, 2, "txstat raw backlog should cap at 2");
    assert_eq!(in_raw_cnt, 2, "input raw backlog should cap at 2");
    #[cfg(debug_assertions)]
    if backoff_t0.elapsed() < std::time::Duration::from_secs(4) {
        assert!(
            s.txs.txstat.seal_spawn_count_for_test() <= 2,
            "txstat retry backoff must bound blocked spawns, got {}",
            s.txs.txstat.seal_spawn_count_for_test()
        );
        assert!(
            s.txs.input.seal_spawn_count_for_test() <= 2,
            "input retry backoff must bound blocked spawns, got {}",
            s.txs.input.seal_spawn_count_for_test()
        );
    }
    assert!(
        s.txs.txstat.active_tail().file().logical_len() > TXSTAT_BODY_HEADER + 1024,
        "oversized active tail should accumulate while backlog is capped"
    );

    let mut all_stats = exp1;
    all_stats.extend(exp2);
    all_stats.extend(exp3);
    all_stats.extend(exp4);
    let mut all_edges = ed1;
    all_edges.extend(ed2);
    all_edges.extend(ed3);
    all_edges.extend(ed4);
    let mut all_h = h1;
    all_h.extend(h2);
    all_h.extend(h3);
    all_h.extend(h4);
    assert_eq!(
        s.txs
            .txstat
            .get_range(1, all_stats.len() as u64, None)
            .unwrap(),
        all_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    // Straddling read_index_window (native + serial) explicitly spanning ColdSeg::Raw -> non-empty active tail!
    let tail_first = s.txs.input.tail_first_fk();
    assert!(tail_first > 1 && tail_first <= all_edges.len() as u64);
    let raw_straddle = IndexHeight {
        height: all_h[0].height,
        header_fk: all_h[0].header_fk,
        first: Fk(1),
        n: all_edges.len() as u32,
        tweaks: false,
    };
    assert!(raw_straddle.first.0 < tail_first);
    assert!(raw_straddle.first.0 + u64::from(raw_straddle.n) > tail_first);
    let rw_native = read_index_window(&s.txs, &[raw_straddle]).unwrap();
    let rw_serial = read_window(&s.txs, &[raw_straddle], &mut Reader::Serial).unwrap();
    assert_eq!(rw_native.blocks[0].edges, all_edges);
    assert_eq!(rw_serial.blocks[0].edges, all_edges);

    // Remove ALL obstructions -> ONE finish_pending_cold_seals seals seg 1,
    // seg 2, AND rolls + splits the oversized active tail into bounded <= 512 B chunks!
    std::fs::remove_dir_all(&blocker).unwrap();
    std::fs::remove_dir_all(&blocker2).unwrap();
    std::fs::remove_dir_all(&in_blocker).unwrap();
    std::fs::remove_dir_all(&in_blocker2).unwrap();
    s.txs.finish_pending_cold_seals().unwrap();
    assert_eq!(
        s.txs.txstat.active_tail().file().logical_len(),
        TXSTAT_BODY_HEADER
    );
    assert_eq!(
        s.txs.input.active_tail().file().logical_len(),
        FILE_HEADER_LEN as u64
    );
    s.flush_for_shutdown(true).unwrap();
    drop(s);

    assert_bounded_sealed_recovery(&dir, &all_stats, &all_edges);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn txstat_lazy_stamp_on_raw_segment_and_replace_crash_orphan() {
    let dir = tmp_dir("txstat-raw-stamp");
    let s = Store::create_tiny(&dir).unwrap();
    s.txs.txstat.set_cold_seg_target_bytes(512);
    s.txs.input.set_cold_seg_target_bytes(1024 * 1024);

    let tx_cold = TxStat::cold_dir(&dir);
    rbitcoin_store::cold_seg::ensure_manifest_initialized(
        &tx_cold,
        &ColdManifest::empty(TableKind::TxStat, TXSTAT_BODY_HEADER),
    )
    .unwrap();
    let blocker = tx_cold.join(format!("{}.tmp", seg_file_name(1)));
    std::fs::create_dir_all(&blocker).unwrap();

    let items: Vec<_> = (1..=100u64).map(|i| make_tx(i, None)).collect();
    let stats: Vec<_> = (1..=100u64).map(make_stat).collect();
    // Append 30 rows, zero out fk=20 and fk=30 (unstamped), then append 50 more rows
    // so rows 1..=80 rotate into ColdSeg::Raw (blocked from sealing yet), and append
    // 10 more rows into the active hot tail (81..=90).
    s.txs
        .put_full_batch_indexed_with_txstat(&items[..30], false, &stats[..30])
        .unwrap();
    s.txs
        .txstat
        .active_tail()
        .file()
        .write_at_pwrite(TXSTAT_BODY_HEADER + 19 * 8, &[0u8; 8])
        .unwrap();
    s.txs
        .txstat
        .active_tail()
        .file()
        .write_at_pwrite(TXSTAT_BODY_HEADER + 29 * 8, &[0u8; 8])
        .unwrap();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[30..80], false, &stats[30..80])
        .unwrap();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[80..90], false, &stats[80..90])
        .unwrap();
    assert!(!tx_cold.join(seg_file_name(1)).exists());
    assert_eq!(s.txs.txstat.cold_end(), 80);

    // 1. Lazy-stamping unstamped fk=20 while seg 1 is ColdSeg::Raw MUST succeed
    //    (NOT Unavailable), immediately become readable, and reject conflicts.
    assert_eq!(s.txs.txstat.get_cell(Fk(20)).unwrap(), [0u8; 8]);
    s.txs.txstat.write_row(Fk(20), &stats[19]).unwrap();
    assert_eq!(
        rbitcoin_store::txstat::parse_cell(s.txs.txstat.get_cell(Fk(20)).unwrap()).unwrap(),
        rbitcoin_store::txstat::CellParse::Complete(stats[19])
    );
    assert_eq!(
        s.txs.txstat.get_range(19, 21, None).unwrap(),
        vec![Some(stats[18]), Some(stats[19]), Some(stats[20])]
    );
    let mut bad = stats[19];
    bad.fee_sat += 123;
    assert!(s.txs.txstat.write_row(Fk(20), &bad).is_err());

    // 2. write_block_rows covering unstamped ColdSeg::Raw fk=30 also succeeds.
    s.txs
        .txstat
        .write_block_rows(Fk(1), 30, &stats[29..32])
        .unwrap();
    assert_eq!(
        rbitcoin_store::txstat::parse_cell(s.txs.txstat.get_cell(Fk(30)).unwrap()).unwrap(),
        rbitcoin_store::txstat::CellParse::Complete(stats[29])
    );

    // 3. Concurrent range readers MUST never lose visibility while Raw -> Sealed publishes!
    let store_arc = Arc::new(s);
    let stop_readers = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader_reads = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let reader_store = Arc::clone(&store_arc);
    let reader_stop = Arc::clone(&stop_readers);
    let reader_reads_bg = Arc::clone(&reader_reads);
    let want20 = stats[19];
    let want30 = stats[29];
    struct ReaderGuard {
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for ReaderGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
    let mut reader_guard = ReaderGuard {
        stop: Arc::clone(&stop_readers),
        handle: Some(std::thread::spawn(move || {
            while !reader_stop.load(Ordering::Acquire) {
                let range = reader_store.txs.txstat.get_range(1, 90, None).unwrap();
                assert_eq!(range[19], Some(want20));
                assert_eq!(range[29], Some(want30));
                reader_reads_bg.fetch_add(1, Ordering::Release);
            }
        })),
    };
    // Ensure the reader thread has started and verified pre-publication reads.
    while reader_reads.load(Ordering::Acquire) == 0 {
        if reader_guard
            .handle
            .as_ref()
            .is_some_and(|h| h.is_finished())
        {
            reader_guard.handle.take().unwrap().join().unwrap();
        }
        std::thread::yield_now();
    }

    // 4. Removing the blocker and draining seals publishes seg 1 with both
    //    durable stamps already baked into seg.000001.zst!
    std::fs::remove_dir_all(&blocker).unwrap();
    store_arc.txs.finish_pending_cold_seals().unwrap();
    let reads_after_pub = reader_reads.load(Ordering::Acquire);
    while reader_reads.load(Ordering::Acquire) <= reads_after_pub {
        if reader_guard
            .handle
            .as_ref()
            .is_some_and(|h| h.is_finished())
        {
            reader_guard.handle.take().unwrap().join().unwrap();
        }
        std::thread::yield_now();
    }
    stop_readers.store(true, Ordering::Release);
    reader_guard.handle.take().unwrap().join().unwrap();

    let (_, raw_cnt) = manifest_raw_count(&tx_cold, TableKind::TxStat);
    assert_eq!(raw_cnt, 0);
    // Simulate a crash between replace_sealed_segment manifest rename and old
    // seg unlink by leaving an unreferenced seg.000099.zst orphan behind.
    let orphan_seg = tx_cold.join(seg_file_name(99));
    std::fs::write(&orphan_seg, b"pre-unlink-crash-orphan").unwrap();

    store_arc.txs.sync_class_a_data().unwrap();
    store_arc.flush_for_shutdown(true).unwrap();
    drop(store_arc);

    // Reopen sweeps the unreferenced orphan AND preserves both lazy-stamped cells!
    let reopened = Store::open_tiny(&dir).unwrap();
    assert!(
        !orphan_seg.exists(),
        "reopen must sweep orphaned replaced segment"
    );
    assert_eq!(
        rbitcoin_store::txstat::parse_cell(reopened.txs.txstat.get_cell(Fk(20)).unwrap()).unwrap(),
        rbitcoin_store::txstat::CellParse::Complete(stats[19])
    );
    assert_eq!(
        rbitcoin_store::txstat::parse_cell(reopened.txs.txstat.get_cell(Fk(30)).unwrap()).unwrap(),
        rbitcoin_store::txstat::CellParse::Complete(stats[29])
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn txstat_raw_lazy_stamp_survives_blocked_shutdown_and_reopen() {
    let dir = tmp_dir("txstat-raw-stamp-shutdown");
    let items: Vec<_> = (1..=80u64).map(|i| make_tx(i, None)).collect();
    let stats: Vec<_> = (1..=80u64).map(make_stat).collect();
    {
        let s = Store::create_tiny(&dir).unwrap();
        s.txs.txstat.set_cold_seg_target_bytes(512);
        s.txs.input.set_cold_seg_target_bytes(1024 * 1024);
        let cold = TxStat::cold_dir(&dir);
        rbitcoin_store::cold_seg::ensure_manifest_initialized(
            &cold,
            &ColdManifest::empty(TableKind::TxStat, TXSTAT_BODY_HEADER),
        )
        .unwrap();
        std::fs::create_dir_all(cold.join(format!("{}.tmp", seg_file_name(1)))).unwrap();
        s.txs
            .put_full_batch_indexed_with_txstat(&items[..30], false, &stats[..30])
            .unwrap();
        s.txs
            .txstat
            .active_tail()
            .file()
            .write_at_pwrite(TXSTAT_BODY_HEADER + 19 * 8, &[0u8; 8])
            .unwrap();
        s.txs
            .put_full_batch_indexed_with_txstat(&items[30..80], false, &stats[30..80])
            .unwrap();
        assert_eq!(s.txs.txstat.get_cell(Fk(20)).unwrap(), [0u8; 8]);
        s.txs.txstat.write_row(Fk(20), &stats[19]).unwrap();
        // Flush & shutdown while seg.000001.zst.tmp is STILL blocked!
        s.txs.flush().unwrap();
        s.txs.sync_class_a_data().unwrap();
        s.flush_for_shutdown(true).unwrap();
    }
    std::fs::remove_dir_all(TxStat::cold_dir(&dir).join(format!("{}.tmp", seg_file_name(1))))
        .unwrap();
    let reopened = Store::open_tiny(&dir).unwrap();
    assert_eq!(
        rbitcoin_store::txstat::parse_cell(reopened.txs.txstat.get_cell(Fk(20)).unwrap()).unwrap(),
        rbitcoin_store::txstat::CellParse::Complete(stats[19])
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(debug_assertions)]
#[test]
fn multi_checkpoint_roll_raw_reopen_and_migration() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    // 1. Positive IBD roll + seal crossing multiple 1,024-row input.off checkpoints (2,560 rows).
    let dir_ibd = tmp_dir("multi-cp-ibd");
    let (heights, exp_stats, exp_edges);
    {
        let s = Store::create_tiny(&dir_ibd).unwrap();
        s.txs.txstat.set_cold_seg_target_bytes(10_000);
        s.txs.input.set_cold_seg_target_bytes(10_000);
        let (h, st, ed) = append_blocks(&s, 40, 64);
        heights = h;
        exp_stats = st;
        exp_edges = ed;
        assert_eq!(s.txs.input.count(), 2560);
        s.flush_for_shutdown(true).unwrap();
    }
    let reopened = Store::open_tiny(&dir_ibd).unwrap();
    assert!(reopened.txs.input.cold_end() > 2048);
    assert_eq!(
        reopened.txs.txstat.get_range(1, 2560, None).unwrap(),
        exp_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        reopened.txs.input.edges_span(1, 2560).unwrap(),
        exp_edges.iter().cloned().map(Some).collect::<Vec<_>>()
    );
    assert_index_windows_match(&reopened, &heights, &exp_edges);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir_ibd);

    // 2. Positive Schema 31->32 migration across multiple 1,024-row checkpoints,
    //    followed by post-migration runtime roll + seal + reopen.
    let dir_mig = tmp_dir("multi-cp-mig");
    let (mut mig_h, mut mig_st, mut mig_ed);
    {
        let s = Store::create_tiny(&dir_mig).unwrap();
        let (h, st, ed) = append_blocks(&s, 40, 64);
        mig_h = h;
        mig_st = st;
        mig_ed = ed;
        assert_eq!(s.txs.input.count(), 2560);
        s.flush_for_shutdown(true).unwrap();
    }
    write_meta_ver(&dir_mig, 31);
    {
        let s = with_cold_seg_target_for_test(10_000, || Store::open_tiny(&dir_mig).unwrap());
        assert_eq!(check_meta(&dir_mig).unwrap(), SCHEMA_VERSION);
        assert!(s.txs.input.cold_end() > 2048);
        assert_reclaimed_gen0(&dir_mig);
        assert_eq!(
            s.txs.input.edges_span(1, 2560).unwrap(),
            mig_ed.iter().cloned().map(Some).collect::<Vec<_>>()
        );
        // Trigger a subsequent runtime roll + seal on top of the migrated segments.
        s.txs.txstat.set_cold_seg_target_bytes(4096);
        s.txs.input.set_cold_seg_target_bytes(4096);
        let (h2, st2, ed2) = append_blocks(&s, 10, 40);
        mig_h.extend(h2);
        mig_st.extend(st2);
        mig_ed.extend(ed2);
        s.flush_for_shutdown(true).unwrap();
    }
    let final_s = Store::open_tiny(&dir_mig).unwrap();
    let total = mig_st.len() as u64;
    assert_eq!(
        final_s.txs.txstat.get_range(1, total, None).unwrap(),
        mig_st.iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        final_s.txs.input.edges_span(1, total).unwrap(),
        mig_ed.iter().cloned().map(Some).collect::<Vec<_>>()
    );
    assert_index_windows_match(&final_s, &mig_h, &mig_ed);
    drop(final_s);
    let _ = std::fs::remove_dir_all(&dir_mig);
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
}

#[test]
fn raw_catalog_reopens_on_compression_io_error_and_sub_threshold_append_retries() {
    // 1. Open-time recovery compression IO error (e.g. ENOSPC / read-only cold
    //    dir preventing seg.*.zst.tmp creation) must keep a validated Raw
    //    catalog open and readable, and
    // 2. Once backoff clears, a tiny sub-threshold append retries the failed
    //    seal without waiting for the next full tail.
    let dir = tmp_dir("raw-reopen-retry");
    let tx_cold = TxStat::cold_dir(&dir);
    let in_cold = Input::cold_dir(&dir);
    let tx_blocker = tx_cold.join(format!("{}.tmp", seg_file_name(1)));
    let in_blocker = in_cold.join(format!("{}.tmp", seg_file_name(1)));
    let (mut exp_stats, mut exp_edges);
    {
        let s = Store::create_tiny(&dir).unwrap();
        s.txs.txstat.set_cold_seg_target_bytes(512);
        s.txs.input.set_cold_seg_target_bytes(1024);
        std::fs::create_dir_all(&tx_blocker).unwrap();
        std::fs::create_dir_all(&in_blocker).unwrap();
        let (_, st, ed) = append_blocks(&s, 3, 25);
        exp_stats = st;
        exp_edges = ed;
        s.txs.flush().unwrap();
        s.txs.sync_class_a_data().unwrap();
        // Both stems rolled seg 1 to Raw and failed background compression.
        assert_eq!(manifest_raw_count(&tx_cold, TableKind::TxStat).1, 1);
        assert_eq!(manifest_raw_count(&in_cold, TableKind::Input).1, 1);
    }
    // Remove directory blockers so sweep_orphans succeeds cleanly.
    std::fs::remove_dir_all(&tx_blocker).unwrap();
    std::fs::remove_dir_all(&in_blocker).unwrap();

    // Inject a deterministic open-time recovery compression I/O failure on
    // each stem via thread-local dir-sync injection (skipping the 1st dir-sync
    // in `sync_and_sweep_orphans`, failing the 2nd in `ColdSegment::write_streaming`),
    // independent of directory permissions (works even under root/CAP_DAC_OVERRIDE).
    #[cfg(all(unix, debug_assertions))]
    {
        let n = exp_stats.len() as u64;
        rbitcoin_store::io_handle::arm_fail_dir_sync_after(1, 1);
        let tx_reopened = TxStat::open(&dir).unwrap();
        rbitcoin_store::io_handle::disarm_thread_writes();
        assert_eq!(
            tx_reopened.get_range(1, n, None).unwrap(),
            exp_stats.iter().copied().map(Some).collect::<Vec<_>>()
        );
        assert_eq!(manifest_raw_count(&tx_cold, TableKind::TxStat).1, 1);
        drop(tx_reopened);

        rbitcoin_store::io_handle::arm_fail_dir_sync_after(1, 1);
        let in_reopened = Input::open(&dir).unwrap();
        rbitcoin_store::io_handle::disarm_thread_writes();
        assert_eq!(
            in_reopened.edges_span(1, n).unwrap(),
            exp_edges.iter().cloned().map(Some).collect::<Vec<_>>()
        );
        assert_eq!(manifest_raw_count(&in_cold, TableKind::Input).1, 1);
        drop(in_reopened);
    }

    // Sub-threshold append retry (all platforms): block seg 1, open cleanly on
    // Unix or create a fresh Raw segment via runtime roll, then remove blockers
    // and verify a tiny 1-tx append retries and seals even with huge roll target.
    let s2 = Store::open_tiny(&dir).unwrap();
    let tx_b2 = tx_cold.join(format!("{}.tmp", seg_file_name(2)));
    let in_b2 = in_cold.join(format!("{}.tmp", seg_file_name(2)));
    std::fs::create_dir_all(&tx_b2).unwrap();
    std::fs::create_dir_all(&in_b2).unwrap();
    s2.txs.txstat.set_cold_seg_target_bytes(512);
    s2.txs.input.set_cold_seg_target_bytes(1024);
    let (_, st_r, ed_r) = append_blocks(&s2, 3, 25);
    exp_stats.extend(st_r);
    exp_edges.extend(ed_r);
    s2.txs.flush().unwrap();
    assert_eq!(manifest_raw_count(&tx_cold, TableKind::TxStat).1, 1);
    assert_eq!(manifest_raw_count(&in_cold, TableKind::Input).1, 1);

    std::fs::remove_dir_all(&tx_b2).unwrap();
    std::fs::remove_dir_all(&in_b2).unwrap();
    s2.txs.txstat.set_cold_seg_target_bytes(1024 * 1024);
    s2.txs.input.set_cold_seg_target_bytes(1024 * 1024);
    #[cfg(debug_assertions)]
    {
        s2.txs.txstat.clear_seal_backoff_for_test();
        s2.txs.input.clear_seal_backoff_for_test();
    }
    let (_, st2, ed2) = append_blocks(&s2, 1, 1);
    exp_stats.extend(st2);
    exp_edges.extend(ed2);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while manifest_raw_count(&tx_cold, TableKind::TxStat).1 > 0
        || manifest_raw_count(&in_cold, TableKind::Input).1 > 0
    {
        assert!(
            std::time::Instant::now() < deadline,
            "sub-threshold append did not retry and publish Raw segment"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
        let (_, st_n, ed_n) = append_blocks(&s2, 1, 1);
        exp_stats.extend(st_n);
        exp_edges.extend(ed_n);
    }
    assert!(tx_cold.join(seg_file_name(2)).is_file());
    assert!(in_cold.join(seg_file_name(2)).is_file());
    s2.flush_for_shutdown(true).unwrap();
    drop(s2);
    let verified = Store::open_tiny(&dir).unwrap();
    let total = exp_stats.len() as u64;
    assert_eq!(
        verified.txs.txstat.get_range(1, total, None).unwrap(),
        exp_stats.into_iter().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        verified.txs.input.edges_span(1, total).unwrap(),
        exp_edges.into_iter().map(Some).collect::<Vec<_>>()
    );
    drop(verified);
}

#[test]
fn deferred_pre_publish_roll_does_not_fail_or_latch_settled_append() {
    let dir = tmp_dir("deferred-roll");
    let tx_tail_blocker = TxStat::cold_dir(&dir).join(tail_file_name(1));
    let in_tail_blocker = Input::cold_dir(&dir).join(tail_file_name(1));
    let (mut exp_stats, mut exp_edges);
    {
        let s = Store::create_tiny(&dir).unwrap();
        s.txs.txstat.set_cold_seg_target_bytes(512);
        s.txs.input.set_cold_seg_target_bytes(512);
        // Block creation of tail.000001.body so pre-publish roll fails with IO error.
        std::fs::create_dir_all(&tx_tail_blocker).unwrap();
        std::fs::create_dir_all(&in_tail_blocker).unwrap();
        // Append crosses the 512 B target: roll must defer without failing the
        // settled append or latching Class A.
        let (_, st1, ed1) = append_blocks(&s, 4, 25);
        exp_stats = st1;
        exp_edges = ed1;
        // Subsequent append must still succeed (Class A is not latched).
        let (_, st2, ed2) = append_blocks(&s, 2, 10);
        exp_stats.extend(st2);
        exp_edges.extend(ed2);
        assert_eq!(s.txs.txstat.tail_gen(), 0);
        assert_eq!(s.txs.input.tail_gen(), 0);

        // Remove blockers, clear roll backoff, and confirm the next append rolls
        // and seals cleanly.
        std::fs::remove_dir_all(&tx_tail_blocker).unwrap();
        std::fs::remove_dir_all(&in_tail_blocker).unwrap();
        #[cfg(debug_assertions)]
        {
            s.txs.txstat.clear_seal_backoff_for_test();
            s.txs.input.clear_seal_backoff_for_test();
        }
        let (_, st3, ed3) = append_blocks(&s, 1, 5);
        exp_stats.extend(st3);
        exp_edges.extend(ed3);
        // The append itself must have retried and rolled both tails before shutdown.
        assert!(
            s.txs.txstat.tail_gen() >= 1 && s.txs.input.tail_gen() >= 1,
            "runtime append must roll deferred tails before flush_for_shutdown"
        );
        s.flush_for_shutdown(true).unwrap();
        assert!(s.txs.txstat.cold_end() > 0);
        assert!(s.txs.input.cold_end() > 0);
    }
    let reopened = Store::open_tiny(&dir).unwrap();
    let total = exp_stats.len() as u64;
    assert_eq!(
        reopened.txs.txstat.get_range(1, total, None).unwrap(),
        exp_stats.into_iter().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        reopened.txs.input.edges_span(1, total).unwrap(),
        exp_edges.into_iter().map(Some).collect::<Vec<_>>()
    );
    drop(reopened);
}

#[test]
fn sealed_input_edges_and_write_block_rows_fk_zero_invariants() {
    use rbitcoin_store::file::TableFile;

    let dir = tmp_dir("sealed-edges-fk0");
    let exp_edges;
    {
        let s = Store::create_tiny(&dir).unwrap();
        s.txs.txstat.set_cold_seg_target_bytes(512);
        s.txs.input.set_cold_seg_target_bytes(512);
        let (_, _, ed) = append_blocks(&s, 4, 30);
        exp_edges = ed;
        // Thread 9: write_block_rows with first_fk == 0 and non-empty rows must
        // preserve InvalidFk rather than returning Corrupt.
        let row = TxStatRow {
            fee_sat: 1000,
            base: 200,
            wit_extra: 0,
        };
        assert!(matches!(
            s.txs.txstat.write_block_rows(Fk(1), 0, &[row]),
            Err(StoreError::InvalidFk)
        ));
        s.flush_for_shutdown(true).unwrap();
        assert!(s.txs.input.cold_end() >= 2);
    }
    // Thread 6: a zero-sum locator change (2,2 -> 0,4) inside a sealed segment
    // preserves tail_raw_base_off; both `edges(Fk(2))` and `edges_span(2, 2)`
    // must return the sealed frame's edges consistently.
    {
        let loc_tf = TableFile::open(dir.join("input.loc"), TableKind::InputLoc).unwrap();
        loc_tf
            .write_at(FILE_HEADER_LEN as u64 + 2, &0u16.to_le_bytes())
            .unwrap();
        loc_tf
            .write_at(FILE_HEADER_LEN as u64 + 4, &4u16.to_le_bytes())
            .unwrap();
        loc_tf.flush().unwrap();
    }
    let input = Input::open(&dir).unwrap();
    assert_eq!(
        input.edges(Fk(2)).unwrap(),
        Some(exp_edges[1].clone()),
        "edges(fk) must read sealed rows from the sealed frame before locator-zero short-circuit"
    );
    assert_eq!(
        input.edges_span(2, 2).unwrap(),
        vec![Some(exp_edges[1].clone())]
    );
    drop(input);
}

#[test]
fn flush_during_unsettled_tail_filling_append_does_not_latch_class_a() {
    // Regression for flush racing between the last Class A stem write and
    // `settle()`: stem counts exceed `settled_count()` while the active tail
    // is above the roll target. `flush()` must skip rolling those unsettled
    // rows rather than returning `Corrupt` and latching Class A.
    let dir = tmp_dir("flush-unsettled");
    let s = Store::create_tiny(&dir).unwrap();
    append_blocks(&s, 1, 10);
    s.txs.flush().unwrap();
    let settled_before = s.txs.settled_count();
    assert_eq!(settled_before, 10);

    // Lower targets and advance txstat + input past `settled_count()` without
    // calling `settle()`, simulating the window between writer drop and settle.
    s.txs.txstat.set_cold_seg_target_bytes(64);
    s.txs.input.set_cold_seg_target_bytes(64);
    let extra_stats: Vec<TxStatRow> = (11..=30).map(make_stat).collect();
    s.txs
        .txstat
        .append_batch(settled_before, &extra_stats)
        .unwrap();
    let extra_edges: Vec<Vec<InputEdge>> = (11..=30).map(|_| vec![InputEdge::coinbase()]).collect();
    s.txs.input.append_staged(&extra_edges).unwrap();
    s.txs.input.publish_staged().unwrap();
    assert!(s.txs.txstat.count() > settled_before);
    assert!(s.txs.input.count() > settled_before);

    // `flush()` must succeed and leave Class A unlatched.
    s.txs.flush().unwrap();
    s.txs.sync_class_a_data().unwrap();
    assert_eq!(s.txs.txstat.tail_gen(), 0);
    assert_eq!(s.txs.input.tail_gen(), 0);
    drop(s);
}
