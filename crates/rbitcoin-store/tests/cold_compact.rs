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

fn set_targets(s: &Store, tx_bytes: u64, in_bytes: u64) {
    s.txs.txstat.set_cold_seg_target_bytes(tx_bytes);
    s.txs.input.set_cold_seg_target_bytes(in_bytes);
}

fn assert_stats_and_edges(s: &Store, exp_stats: &[TxStatRow], exp_edges: &[Vec<InputEdge>]) {
    let total = exp_stats.len() as u64;
    assert_eq!(
        s.txs.txstat.get_range(1, total, None).unwrap(),
        exp_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );
    assert_eq!(
        s.txs.input.edges_span(1, total).unwrap(),
        exp_edges.iter().cloned().map(Some).collect::<Vec<_>>()
    );
}

fn assert_complete_cell(txstat: &TxStat, fk: u64, expected: TxStatRow) {
    assert_eq!(
        rbitcoin_store::txstat::parse_cell(txstat.get_cell(Fk(fk)).unwrap()).unwrap(),
        rbitcoin_store::txstat::CellParse::Complete(expected)
    );
}

fn table_logical_len(path: &Path, kind: TableKind) -> u64 {
    rbitcoin_store::file::TableFile::open(path, kind)
        .unwrap()
        .logical_len()
}

fn append_table_bytes(path: &Path, kind: TableKind, bytes: &[u8]) {
    let tf = rbitcoin_store::file::TableFile::open(path, kind).unwrap();
    let len = tf.logical_len();
    tf.write_at(len, bytes).unwrap();
    tf.flush().unwrap();
}

fn patch_input_loc(dir: &Path, fk: u64, expect_old: Option<u16>, new_val: u16) {
    let loc_path = dir.join("input.loc");
    let mut loc = std::fs::read(&loc_path).unwrap();
    let slot_off = FILE_HEADER_LEN + (fk as usize - 1) * 2;
    if let Some(old) = expect_old {
        assert_eq!(&loc[slot_off..slot_off + 2], &old.to_le_bytes());
    }
    loc[slot_off..slot_off + 2].copy_from_slice(&new_val.to_le_bytes());
    std::fs::write(&loc_path, &loc).unwrap();
}

fn block_seg_tmps(cold_dir: &Path, kind: TableKind, header_len: u64, seg_ids: &[u32]) {
    rbitcoin_store::cold_seg::ensure_manifest_initialized(
        cold_dir,
        &ColdManifest::empty(kind, header_len),
    )
    .unwrap();
    for &id in seg_ids {
        std::fs::create_dir_all(cold_dir.join(format!("{}.tmp", seg_file_name(id)))).unwrap();
    }
}

fn seed_store(
    dir: &Path,
    n_blocks: usize,
    txs_per_block: usize,
    targets: Option<(u64, u64)>,
) -> (Vec<IndexHeight>, Vec<TxStatRow>, Vec<Vec<InputEdge>>) {
    let s = Store::create_tiny(dir).unwrap();
    if let Some((tx_b, in_b)) = targets {
        set_targets(&s, tx_b, in_b);
    }
    let out = append_blocks(&s, n_blocks, txs_per_block);
    assert_eq!(s.txs.input.count(), (n_blocks * txs_per_block) as u64);
    if targets.is_none() {
        assert_eq!((s.txs.txstat.tail_gen(), s.txs.input.tail_gen()), (0, 0));
    }
    s.flush_for_shutdown(true).unwrap();
    out
}

fn append_coinbase_block(s: &Store, n_txs: u64) {
    let items: Vec<_> = (1..=n_txs).map(|i| make_tx(i, None)).collect();
    let stats: Vec<_> = (1..=n_txs).map(make_stat).collect();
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
}

#[test]
fn ibd_roll_and_seal_bounds_raw_tail_and_serves_all_readers() {
    let dir = tmp_dir("ibd-roll");
    let s = Store::create_tiny(&dir).unwrap();
    // 2 KiB segment target so ~800 txs trigger multiple rolls during append.
    set_targets(&s, 2048, 2048);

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
    assert_stats_and_edges(&s, &exp_stats, &exp_edges);
    for (i, want) in exp_stats.iter().enumerate() {
        assert_complete_cell(&s.txs.txstat, i as u64 + 1, *want);
    }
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
    assert_stats_and_edges(&reopened, &exp_stats, &exp_edges);
    assert_index_windows_match(&reopened, &heights, &exp_edges);
    assert_index_windows_match(&reopened, &[straddle], straddle_exp);
}

#[cfg(debug_assertions)]
#[test]
fn schema_31_to_32_startup_migration_and_crash_restart() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    // 1. Large legacy Schema 31 store migrates on open -> meta 32 + RCLM stubs.
    let dir = tmp_dir("migrate-31");
    let (_, exp_stats, exp_edges) = seed_store(&dir, 15, 40, None);
    write_meta_ver(&dir, 31);
    let orig_txstat_body = std::fs::read(TxStat::body_path(&dir)).unwrap();
    let orig_input_body = std::fs::read(Input::body_path(&dir)).unwrap();
    assert!(orig_txstat_body.len() > 2048 && orig_input_body.len() > 2048);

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
    assert_stats_and_edges(&migrated, &exp_stats, &exp_edges);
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
    let (mut all_stats, mut all_edges) = (exp_stats.clone(), exp_edges.clone());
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
    assert_eq!(
        (resumed.txs.txstat.count(), resumed.txs.input.count()),
        (total_all, total_all)
    );
    assert_stats_and_edges(&resumed, &all_stats, &all_edges);
    drop(resumed);

    // 3. Future schema (33) refuses with BadSchema(33).
    write_meta_ver(&dir, SCHEMA_VERSION + 1);
    assert!(matches!(
        Store::open_tiny(&dir),
        Err(StoreError::BadSchema(v)) if v == SCHEMA_VERSION + 1
    ));

    // 4. Small (< target) Schema 31 store stays on gen-0 with zero .cold/ created.
    let small_dir = tmp_dir("migrate-small");
    seed_store(&small_dir, 2, 5, None);
    write_meta_ver(&small_dir, 31);
    let s_small = Store::open_tiny(&small_dir).unwrap();
    assert_eq!(check_meta(&small_dir).unwrap(), SCHEMA_VERSION);
    assert_eq!(
        (s_small.txs.txstat.tail_gen(), s_small.txs.input.tail_gen()),
        (0, 0)
    );
    assert!(!TxStat::cold_dir(&small_dir).exists() && !Input::cold_dir(&small_dir).exists());
}

#[test]
fn crash_with_unsealed_raw_segment_reads_and_seals_on_reopen() {
    let dir = tmp_dir("raw-crash");
    let (heights, exp_stats, exp_edges) = seed_store(&dir, 10, 30, Some((1024, 1024)));

    // Roll back last segment from Sealed -> Raw in manifest to simulate a crash
    // right after roll_tail_to_raw before background seal published.
    let tx_cold = TxStat::cold_dir(&dir);
    let in_cold = Input::cold_dir(&dir);
    let (mut tx_m, _) = manifest_raw_count(&tx_cold, TableKind::TxStat);
    let (mut in_m, _) = manifest_raw_count(&in_cold, TableKind::Input);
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
    assert_stats_and_edges(&reopened, &exp_stats, &exp_edges);
    assert_eq!(
        read_index_window(&reopened.txs, &heights)
            .unwrap()
            .blocks
            .len(),
        heights.len()
    );
}

#[test]
fn deferred_tail_reclaim_holds_until_reader_drop_and_invalidates_cache() {
    let dir = tmp_dir("deferred-retire");
    let s = Store::create_tiny(&dir).unwrap();
    set_targets(&s, 1024, 1024);

    // First roll moves gen-0 -> tail.000001.body.
    append_blocks(&s, 6, 30);
    s.txs.finish_pending_cold_seals().unwrap();
    let held_tail = s.txs.txstat.active_tail();
    let held_path = held_tail.file().path().to_path_buf();
    assert!(held_tail.tail_gen() >= 1 && held_path.is_file());

    // Trigger another roll + seal while `held_tail` is pinned, then set
    // datadir_bytes_cache right before dropping `held_tail` so an unrelated
    // retirement during the second append cannot clear it first.
    append_blocks(&s, 8, 30);
    s.txs.finish_pending_cold_seals().unwrap();
    assert!(held_path.is_file());
    *s.datadir_bytes_cache.lock().unwrap() = Some((std::time::Instant::now(), 123_456));

    // Dropping the last reader snapshot unlinks the retired tail and invalidates datadir_bytes_cache.
    drop(held_tail);
    assert!(!held_path.exists());
    assert!(s.datadir_bytes_cache.lock().unwrap().is_none());
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn manifest_dir_sync_eio_latches_class_a() {
    let dir = tmp_dir("dir-sync-eio");
    let s = Store::create_tiny(&dir).unwrap();
    set_targets(&s, 512, 512);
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
}

#[test]
fn split_datadir_cold_and_missing_meta_wipe_guard() {
    let hot = tmp_dir("split-hot");
    let cold = tmp_dir("split-cold");
    let layout = StoreLayout::tiny(hot.to_path_buf()).with_cold_dir(cold.to_path_buf());
    {
        let s = Store::create_layout(layout.clone()).unwrap();
        set_targets(&s, 1024, 1024);
        append_blocks(&s, 8, 30);
        s.flush_for_shutdown(true).unwrap();
    }
    assert!(TxStat::cold_dir(&cold).is_dir() && Input::cold_dir(&cold).is_dir());
    assert!(!TxStat::cold_dir(&hot).exists() && !Input::cold_dir(&hot).exists());

    // Split misplacement: cold dir left in hot dir while missing in cold dir refuses.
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
}

#[test]
fn fail_closed_truncate_below_cold_end_and_hot_tail_truncate() {
    let dir = tmp_dir("truncate");
    let s = Store::create_tiny(&dir).unwrap();
    set_targets(&s, 1024, 1024);
    let (_, exp_stats, exp_edges) = append_blocks(&s, 8, 30);
    s.txs.finish_pending_cold_seals().unwrap();

    let (tx_cold_end, in_cold_end) = (s.txs.txstat.cold_end(), s.txs.input.cold_end());
    assert!(tx_cold_end > 0 && in_cold_end > 0);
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
    assert_eq!((s.txs.txstat.count(), s.txs.input.count()), (keep, keep));
    s.txs.txstat.flush().unwrap();
    s.txs.input.flush().unwrap();
    drop(s);

    let (tx2, in2) = (TxStat::open(&dir).unwrap(), Input::open(&dir).unwrap());
    assert_eq!((tx2.count(), in2.count()), (keep, keep));
    assert_eq!(
        in2.edges_span(1, keep).unwrap(),
        exp_edges[..keep as usize]
            .iter()
            .cloned()
            .map(Some)
            .collect::<Vec<_>>()
    );
}

#[test]
fn txstat_cold_unstamped_and_overflow_write_guards() {
    let dir = tmp_dir("txstat-guards");
    let s = Store::create_tiny(&dir).unwrap();
    set_targets(&s, 512, 1024 * 1024);

    // 1. Unstamped [0u8; 8] cells never pin the tail: roll still succeeds and bounds disk.
    let items: Vec<_> = (1..=100u64).map(|i| make_tx(i, None)).collect();
    let mut stats: Vec<_> = (1..=100u64).map(make_stat).collect();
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
    stats[0] = wide_128;
    s.txs
        .txstat
        .write_block_rows(Fk(1), 1, &stats[..10])
        .unwrap();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[20..30], false, &stats[20..30])
        .unwrap();
    for fk_zero in [20u64, 25] {
        s.txs
            .txstat
            .active_tail()
            .file()
            .write_at_pwrite(TXSTAT_BODY_HEADER + (fk_zero - 1) * 8, &[0u8; 8])
            .unwrap();
    }
    s.txs
        .put_full_batch_indexed_with_txstat(&items[30..], false, &stats[30..])
        .unwrap();
    s.txs.finish_pending_cold_seals().unwrap();
    assert!(s.txs.txstat.cold_end() >= 80);

    // 2. Idempotent write_row & write_block_rows on stamped cold cells succeed;
    //    mismatched cell OR mismatched overflow tail fails closed.
    s.txs.txstat.write_row(Fk(2), &stats[1]).unwrap();
    let mut mismatch = stats[1];
    mismatch.fee_sat += 999;
    assert!(s.txs.txstat.write_row(Fk(2), &mismatch).is_err());

    s.txs
        .txstat
        .write_block_rows(Fk(1), 1, &stats[..10])
        .unwrap();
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
    let truncated_uleb_blob =
        rbitcoin_store::txstat::encode_ovf_blob(&[(0u16, vec![0x80u8])]).unwrap();
    for bad_blob in [&[][..], &truncated_uleb_blob[..]] {
        s.txs.txstat.put_header_blob(Fk(1), bad_blob).unwrap();
        assert_eq!(
            s.txs.txstat.get_row_merged(Fk(1), 1, bad_blob).unwrap(),
            None
        );
        s.txs
            .txstat
            .write_block_rows(Fk(1), 1, &stats[..10])
            .unwrap();
        let repaired = s.txs.txstat.header_blob(Fk(1)).unwrap();
        assert_eq!(
            s.txs.txstat.get_row_merged(Fk(1), 1, &repaired).unwrap(),
            Some(wide_128)
        );
    }

    // 4. Lazy stamping of unstamped cold cells (both write_row on fk=20 and
    //    write_block_rows with overflow on fk=25) durably replaces the sealed
    //    segment, retires the old segment file, and persists across reopen.
    let tx_cold = TxStat::cold_dir(&dir);
    let (m_before, _) = manifest_raw_count(&tx_cold, TableKind::TxStat);
    let old_seg_20 = m_before
        .segments
        .iter()
        .find(|e| e.first_fk <= 20 && 20 <= e.last_fk)
        .unwrap()
        .seg_id;
    assert_eq!(s.txs.txstat.get_cell(Fk(20)).unwrap(), [0u8; 8]);
    assert_eq!(s.txs.txstat.get_cell(Fk(25)).unwrap(), [0u8; 8]);

    s.txs.txstat.write_row(Fk(20), &stats[19]).unwrap();
    assert_complete_cell(&s.txs.txstat, 20, stats[19]);
    assert!(!tx_cold.join(seg_file_name(old_seg_20)).exists());

    let mut conflict20 = stats[19];
    conflict20.fee_sat += 777;
    assert!(s.txs.txstat.write_row(Fk(20), &conflict20).is_err());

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

    let reopened = Store::open_tiny(&dir).unwrap();
    assert_complete_cell(&reopened.txs.txstat, 20, stats[19]);
    let reopened_blob25 = reopened.txs.txstat.header_blob(Fk(2)).unwrap();
    assert_eq!(
        reopened
            .txs
            .txstat
            .get_row_merged(Fk(25), 25, &reopened_blob25)
            .unwrap(),
        Some(wide_128)
    );
}

#[cfg(debug_assertions)]
#[test]
fn damaged_input_loc_across_checkpoint_refuses_seal_and_migration() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    let dir = tmp_dir("bad-loc-cp");
    seed_store(&dir, 32, 64, None);
    patch_input_loc(&dir, 10, Some(2), 0);

    // Schema 31->32 migration MUST refuse rather than shifting edges across checkpoint 1024.
    write_meta_ver(&dir, 31);
    assert!(matches!(
        with_cold_seg_target_for_test(4096, || Store::open_tiny(&dir)),
        Err(StoreError::Corrupt(_))
    ));

    // Opening at Schema 32 ALSO refuses immediately on open-time checkpoint validation.
    write_meta_ver(&dir, SCHEMA_VERSION);
    assert!(matches!(
        Store::open_tiny(&dir),
        Err(StoreError::Corrupt(_))
    ));

    // Corrupting input.loc after a clean open MUST refuse during IBD roll too.
    patch_input_loc(&dir, 10, Some(0), 2);
    let s = Store::open_tiny(&dir).unwrap();
    s.txs.input.set_cold_seg_target_bytes(4096);
    s.txs
        .input
        .loc
        .write_at_pwrite((FILE_HEADER_LEN + 9 * 2) as u64, &[0, 0])
        .unwrap();
    let roll_err =
        s.txs
            .put_full_batch_indexed_with_txstat(&[make_tx(2049, None)], false, &[make_stat(2049)]);
    assert!(matches!(roll_err, Err(StoreError::Corrupt(_))));
    drop(s);

    // 2. Mid-window damaged-locator migration (1,024 rows, target 6,144 B -> seg ends at 768).
    let mid_dir = tmp_dir("bad-loc-mid-window");
    {
        let s = Store::create_tiny(&mid_dir).unwrap();
        append_coinbase_block(&s, 1024);
        assert_eq!(s.txs.input.count(), 1024);
        s.flush_for_shutdown(true).unwrap();
    }
    patch_input_loc(&mid_dir, 10, Some(1), 0);
    write_meta_ver(&mid_dir, 31);
    assert!(matches!(
        with_cold_seg_target_for_test(6144, || Store::open_tiny(&mid_dir)),
        Err(StoreError::Corrupt(_))
    ));
    assert!(
        std::fs::metadata(Input::body_path(&mid_dir)).unwrap().len() > RECLAIMED_STUB_LEN as u64,
        "failed migration must never reclaim gen-0"
    );

    // 3. Post-checkpoint decreased locator on an unsealed ColdSeg::Raw segment.
    let raw_dir = tmp_dir("bad-loc-raw-retry");
    {
        let s = Store::create_tiny(&raw_dir).unwrap();
        set_targets(&s, 1024 * 1024, 9000);
        block_seg_tmps(
            &Input::cold_dir(&raw_dir),
            TableKind::Input,
            FILE_HEADER_LEN as u64,
            &[1],
        );
        append_coinbase_block(&s, 1200);
        assert_eq!(s.txs.input.cold_end(), 1200);
        s.flush_for_shutdown(true).unwrap();
    }
    std::fs::remove_dir_all(Input::cold_dir(&raw_dir).join(format!("{}.tmp", seg_file_name(1))))
        .unwrap();
    patch_input_loc(&raw_dir, 1100, Some(1), 0);
    assert!(matches!(
        Store::open_tiny(&raw_dir),
        Err(StoreError::Corrupt(_))
    ));
}

#[cfg(debug_assertions)]
#[test]
fn post_checkpoint_damaged_loc_and_skew_migration() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    // 1. Post-checkpoint decreased locator on Schema 31->32 migration: 1,200 rows, FK 1105 2->1.
    let post_cp_dir = tmp_dir("bad-loc-post-cp-mig");
    seed_store(&post_cp_dir, 20, 60, None);
    let body_path = Input::body_path(&post_cp_dir);
    let orig_logical_len = table_logical_len(&body_path, TableKind::Input);
    patch_input_loc(&post_cp_dir, 1105, Some(2), 1);
    write_meta_ver(&post_cp_dir, 31);

    // Attempt 1, attempt 2, and exact-threshold target must all refuse without shrinking gen-0.
    let exact_target = orig_logical_len - FILE_HEADER_LEN as u64;
    for target in [9000, 9000, exact_target] {
        assert!(matches!(
            with_cold_seg_target_for_test(target, || Store::open_tiny(&post_cp_dir)),
            Err(StoreError::Corrupt(_))
        ));
        assert_eq!(
            table_logical_len(&body_path, TableKind::Input),
            orig_logical_len
        );
    }

    // 1c. Same damaged locator WITH extra unpublished input.loc row (durable < full) + txid skew.
    append_table_bytes(
        &post_cp_dir.join("input.loc"),
        TableKind::InputLoc,
        &10u16.to_le_bytes(),
    );
    append_table_bytes(
        &post_cp_dir.join("txid.body"),
        TableKind::TxidBody,
        &[0x42u8; 32],
    );
    assert!(matches!(
        with_cold_seg_target_for_test(9000, || Store::open_tiny(&post_cp_dir)),
        Err(StoreError::Corrupt(_))
    ));
    assert_eq!(
        table_logical_len(&body_path, TableKind::Input),
        orig_logical_len
    );

    // 2. Schema 32 reopen with damaged active-tail locator (cold_end <= 1080, FK 1105 2->1).
    let s32_dir = tmp_dir("bad-loc-s32-reopen");
    {
        let s = Store::create_tiny(&s32_dir).unwrap();
        set_targets(&s, 1024 * 1024, 16_000);
        append_blocks(&s, 20, 60);
        assert_eq!(s.txs.input.count(), 1200);
        assert!(s.txs.input.cold_end() > 0 && s.txs.input.cold_end() <= 1080);
        s.flush_for_shutdown(true).unwrap();
    }
    patch_input_loc(&s32_dir, 1105, Some(2), 1);
    assert!(matches!(
        Store::open_tiny(&s32_dir),
        Err(StoreError::Corrupt(_))
    ));
}

#[cfg(debug_assertions)]
#[test]
fn body_only_and_retried_crash_skew_migration_succeeds() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    // 1. Legitimate body-only crash skew on Schema 31 migrates cleanly to Schema 32.
    let body_only_dir = tmp_dir("mig-body-only-skew");
    let (_, _, exp_bo_edges) = seed_store(&body_only_dir, 20, 60, None);
    append_table_bytes(
        &Input::body_path(&body_only_dir),
        TableKind::Input,
        &[0u8; 8],
    );
    write_meta_ver(&body_only_dir, 31);
    let mig_bo = with_cold_seg_target_for_test(9000, || Store::open_tiny(&body_only_dir).unwrap());
    assert_eq!(check_meta(&body_only_dir).unwrap(), SCHEMA_VERSION);
    assert_reclaimed_gen0(&body_only_dir);
    assert_eq!(
        mig_bo.txs.input.edges_span(1, 1200).unwrap(),
        exp_bo_edges.into_iter().map(Some).collect::<Vec<_>>()
    );
    drop(mig_bo);

    // 2. Retried interrupted crash-skew upgrade (txid.body + input.body ahead).
    let skew_dir = tmp_dir("mig-skew-tail");
    let (_, _, exp_skew_edges) = seed_store(&skew_dir, 20, 60, None);
    append_table_bytes(
        &skew_dir.join("txid.body"),
        TableKind::TxidBody,
        &[0x42u8; 32],
    );
    append_table_bytes(&Input::body_path(&skew_dir), TableKind::Input, &[0u8; 8]);
    write_meta_ver(&skew_dir, 31);
    #[cfg(all(unix, debug_assertions))]
    {
        rbitcoin_store::io_handle::arm_fail_dir_sync_after(0, 1);
        let fail_first = with_cold_seg_target_for_test(9000, || Store::open_tiny(&skew_dir));
        rbitcoin_store::io_handle::disarm_thread_writes();
        assert!(fail_first.is_err());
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
}

#[cfg(debug_assertions)]
#[test]
fn pruned_store_body_only_crash_and_checkpoint_capped_migration() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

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
    append_table_bytes(&Input::body_path(&dir), TableKind::Input, &[0u8; 8]);
    write_meta_ver(&dir, 31);
    let migrated = with_cold_seg_target_for_test(9000, || Store::open_tiny(&dir).unwrap());
    assert_eq!(check_meta(&dir).unwrap(), SCHEMA_VERSION);
    assert_reclaimed_gen0(&dir);
    assert_eq!(migrated.txs.input.cold_end(), 1024);
    let expected: Vec<_> = exp_edges.into_iter().map(Some).collect();
    assert_eq!(migrated.txs.input.edges_span(1, 1200).unwrap(), expected);
    // Immediate shutdown (even with a target smaller than the uncheckpointed
    // 1025..=1200 suffix) must preserve the unverified suffix unsealed.
    migrated.txs.input.set_cold_seg_target_bytes(1024);
    migrated.flush_for_shutdown(true).unwrap();
    assert_eq!(migrated.txs.input.cold_end(), 1024);
    drop(migrated);
    let reopened = with_cold_seg_target_for_test(1024, || Store::open_tiny(&dir).unwrap());
    assert_eq!(reopened.txs.input.cold_end(), 1024);
    assert_eq!(reopened.txs.input.edges_span(1, 1200).unwrap(), expected);
    reopened.flush_for_shutdown(true).unwrap();
    assert_eq!(reopened.txs.input.cold_end(), 1024);
}

#[test]
fn standalone_tx_table_open_skew_refusal_preserves_input_lengths() {
    let dir = tmp_dir("standalone-skew-refusal");
    seed_store(&dir, 1, 10, None);
    {
        let t = rbitcoin_store::tx_table::TxTable::open_tiny(&dir).unwrap();
        t.create_loc.truncate_to_count(9).unwrap();
        t.txids.truncate_to_count(9).unwrap();
        t.seqsigwit_loc.truncate_to_count(9).unwrap();
        t.flush().unwrap();
    }
    patch_input_loc(&dir, 5, Some(2), 1);
    let loc_len_before = table_logical_len(&dir.join("input.loc"), TableKind::InputLoc);
    let off_len_before = table_logical_len(&dir.join("input.off"), TableKind::ArrayLink);
    let body_len_before = table_logical_len(&Input::body_path(&dir), TableKind::Input);

    let err = rbitcoin_store::tx_table::TxTable::open_tiny(&dir)
        .err()
        .expect("standalone TxTable::open must refuse damaged input.loc even when input leads");
    assert!(
        err.to_string()
            .contains("input locator does not match seqsigwit input count"),
        "unexpected refusal error: {err}"
    );
    assert_eq!(
        table_logical_len(&dir.join("input.loc"), TableKind::InputLoc),
        loc_len_before
    );
    assert_eq!(
        table_logical_len(&dir.join("input.off"), TableKind::ArrayLink),
        off_len_before
    );
    assert_eq!(
        table_logical_len(&Input::body_path(&dir), TableKind::Input),
        body_len_before
    );
}

#[test]
fn single_batch_overshoot_folds_final_sliver() {
    let dir = tmp_dir("sliver-fold");
    let (exp_stats, exp_edges);
    {
        let s = Store::create_tiny(&dir).unwrap();
        set_targets(&s, 1024, 2048);
        let (_, st, ed) = append_blocks(&s, 1, 140);
        exp_stats = st;
        exp_edges = ed;
        s.flush_for_shutdown(true).unwrap();
        assert_eq!(s.txs.txstat.cold_segment_count(), 1);
        assert_eq!(s.txs.input.cold_segment_count(), 1);
    }
    let reopened = Store::open_tiny(&dir).unwrap();
    assert_eq!(reopened.txs.txstat.cold_segment_count(), 1);
    assert_eq!(reopened.txs.input.cold_segment_count(), 1);
    assert_stats_and_edges(&reopened, &exp_stats, &exp_edges);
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
    for seg_id in [1, 2] {
        assert!(tx_cold.join(seg_file_name(seg_id)).is_file());
        assert!(in_cold.join(seg_file_name(seg_id)).is_file());
    }
    let (tx_m, tx_raw) = manifest_raw_count(&tx_cold, TableKind::TxStat);
    let (in_m, in_raw) = manifest_raw_count(&in_cold, TableKind::Input);
    assert_eq!((tx_raw, in_raw), (0, 0));
    assert!(tx_m.segments.len() >= 5 && in_m.segments.len() >= 5);
    for seg in &tx_m.segments {
        let seg_bytes = (seg.last_fk - seg.first_fk + 1) * 8;
        assert!(
            seg_bytes < 512 + 256,
            "seg {} exceeded 1.5x target ({seg_bytes} B)",
            seg.seg_id
        );
    }
    let reopened = Store::open_tiny(dir).unwrap();
    assert_stats_and_edges(&reopened, all_stats, all_edges);
}

#[test]
fn failed_background_seal_does_not_break_append_or_flush_and_retries() {
    let dir = tmp_dir("bg-seal-fail");
    let s = Store::create_tiny(&dir).unwrap();
    set_targets(&s, 512, 512);

    let tx_cold = TxStat::cold_dir(&dir);
    let in_cold = Input::cold_dir(&dir);
    block_seg_tmps(&tx_cold, TableKind::TxStat, TXSTAT_BODY_HEADER, &[1, 2]);
    block_seg_tmps(&in_cold, TableKind::Input, FILE_HEADER_LEN as u64, &[1, 2]);

    #[cfg(debug_assertions)]
    let backoff_t0 = std::time::Instant::now();
    let (mut all_h, mut all_stats, mut all_edges) = append_blocks(&s, 4, 25);
    for (nb, tpb) in [(4, 25), (10, 25), (1, 10)] {
        let (h, st, ed) = append_blocks(&s, nb, tpb);
        all_h.extend(h);
        all_stats.extend(st);
        all_edges.extend(ed);
    }
    s.txs.flush().unwrap();
    s.txs.sync_class_a_data().unwrap();
    assert!(!tx_cold.join(seg_file_name(1)).exists() && !in_cold.join(seg_file_name(1)).exists());
    assert_eq!(manifest_raw_count(&tx_cold, TableKind::TxStat).1, 2);
    assert_eq!(manifest_raw_count(&in_cold, TableKind::Input).1, 2);
    #[cfg(debug_assertions)]
    if backoff_t0.elapsed() < std::time::Duration::from_secs(4) {
        assert!(s.txs.txstat.seal_spawn_count_for_test() <= 2);
        assert!(s.txs.input.seal_spawn_count_for_test() <= 2);
    }
    assert!(s.txs.txstat.active_tail().file().logical_len() > TXSTAT_BODY_HEADER + 1024);
    assert_eq!(
        s.txs
            .txstat
            .get_range(1, all_stats.len() as u64, None)
            .unwrap(),
        all_stats.iter().copied().map(Some).collect::<Vec<_>>()
    );

    // Straddling read_index_window (native + serial) spanning ColdSeg::Raw -> active tail.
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
    assert_eq!(
        read_index_window(&s.txs, &[raw_straddle]).unwrap().blocks[0].edges,
        all_edges
    );
    assert_eq!(
        read_window(&s.txs, &[raw_straddle], &mut Reader::Serial)
            .unwrap()
            .blocks[0]
            .edges,
        all_edges
    );

    for seg_id in [1, 2] {
        std::fs::remove_dir_all(tx_cold.join(format!("{}.tmp", seg_file_name(seg_id)))).unwrap();
        std::fs::remove_dir_all(in_cold.join(format!("{}.tmp", seg_file_name(seg_id)))).unwrap();
    }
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
}

#[test]
fn txstat_lazy_stamp_on_raw_segment_and_replace_crash_orphan() {
    let dir = tmp_dir("txstat-raw-stamp");
    let s = Store::create_tiny(&dir).unwrap();
    set_targets(&s, 512, 1024 * 1024);

    let tx_cold = TxStat::cold_dir(&dir);
    block_seg_tmps(&tx_cold, TableKind::TxStat, TXSTAT_BODY_HEADER, &[1]);

    let items: Vec<_> = (1..=100u64).map(|i| make_tx(i, None)).collect();
    let stats: Vec<_> = (1..=100u64).map(make_stat).collect();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[..30], false, &stats[..30])
        .unwrap();
    for fk_zero in [20u64, 30] {
        s.txs
            .txstat
            .active_tail()
            .file()
            .write_at_pwrite(TXSTAT_BODY_HEADER + (fk_zero - 1) * 8, &[0u8; 8])
            .unwrap();
    }
    s.txs
        .put_full_batch_indexed_with_txstat(&items[30..80], false, &stats[30..80])
        .unwrap();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[80..90], false, &stats[80..90])
        .unwrap();
    assert!(!tx_cold.join(seg_file_name(1)).exists());
    assert_eq!(s.txs.txstat.cold_end(), 80);

    // 1. Lazy-stamping unstamped fk=20 while seg 1 is ColdSeg::Raw succeeds & rejects conflicts.
    assert_eq!(s.txs.txstat.get_cell(Fk(20)).unwrap(), [0u8; 8]);
    s.txs.txstat.write_row(Fk(20), &stats[19]).unwrap();
    assert_complete_cell(&s.txs.txstat, 20, stats[19]);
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
    assert_complete_cell(&s.txs.txstat, 30, stats[29]);

    // 3. Concurrent range readers never lose visibility while Raw -> Sealed publishes.
    let store_arc = Arc::new(s);
    let stop_readers = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader_reads = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (reader_store, reader_stop, reader_reads_bg) = (
        Arc::clone(&store_arc),
        Arc::clone(&stop_readers),
        Arc::clone(&reader_reads),
    );
    let (want20, want30) = (stats[19], stats[29]);
    struct ReaderGuard {
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl ReaderGuard {
        fn wait_past(&mut self, reads: &std::sync::atomic::AtomicU64, target: u64) {
            while reads.load(Ordering::Acquire) <= target {
                if self.handle.as_ref().is_some_and(|h| h.is_finished()) {
                    self.handle.take().unwrap().join().unwrap();
                }
                std::thread::yield_now();
            }
        }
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
    reader_guard.wait_past(&reader_reads, 0);

    // 4. Removing blocker and draining seals publishes seg 1 with both stamps baked in.
    std::fs::remove_dir_all(tx_cold.join(format!("{}.tmp", seg_file_name(1)))).unwrap();
    store_arc.txs.finish_pending_cold_seals().unwrap();
    let reads_after_pub = reader_reads.load(Ordering::Acquire);
    reader_guard.wait_past(&reader_reads, reads_after_pub);
    stop_readers.store(true, Ordering::Release);
    reader_guard.handle.take().unwrap().join().unwrap();

    assert_eq!(manifest_raw_count(&tx_cold, TableKind::TxStat).1, 0);
    let orphan_seg = tx_cold.join(seg_file_name(99));
    std::fs::write(&orphan_seg, b"pre-unlink-crash-orphan").unwrap();
    store_arc.txs.sync_class_a_data().unwrap();
    store_arc.flush_for_shutdown(true).unwrap();
    drop(store_arc);

    let reopened = Store::open_tiny(&dir).unwrap();
    assert!(
        !orphan_seg.exists(),
        "reopen must sweep orphaned replaced segment"
    );
    assert_complete_cell(&reopened.txs.txstat, 20, stats[19]);
    assert_complete_cell(&reopened.txs.txstat, 30, stats[29]);
}

#[test]
fn txstat_raw_lazy_stamp_survives_blocked_shutdown_and_reopen() {
    let dir = tmp_dir("txstat-raw-stamp-shutdown");
    let items: Vec<_> = (1..=80u64).map(|i| make_tx(i, None)).collect();
    let stats: Vec<_> = (1..=80u64).map(make_stat).collect();
    {
        let s = Store::create_tiny(&dir).unwrap();
        set_targets(&s, 512, 1024 * 1024);
        block_seg_tmps(
            &TxStat::cold_dir(&dir),
            TableKind::TxStat,
            TXSTAT_BODY_HEADER,
            &[1],
        );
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
        s.txs.flush().unwrap();
        s.txs.sync_class_a_data().unwrap();
        s.flush_for_shutdown(true).unwrap();
    }
    std::fs::remove_dir_all(TxStat::cold_dir(&dir).join(format!("{}.tmp", seg_file_name(1))))
        .unwrap();
    let reopened = Store::open_tiny(&dir).unwrap();
    assert_complete_cell(&reopened.txs.txstat, 20, stats[19]);
}

#[cfg(debug_assertions)]
#[test]
fn multi_checkpoint_roll_raw_reopen_and_migration() {
    use rbitcoin_store::cold_seg::with_cold_seg_target_for_test;

    // 1. Positive IBD roll + seal crossing multiple 1,024-row checkpoints (2,560 rows).
    let dir_ibd = tmp_dir("multi-cp-ibd");
    let (heights, exp_stats, exp_edges) = seed_store(&dir_ibd, 40, 64, Some((10_000, 10_000)));
    let reopened = Store::open_tiny(&dir_ibd).unwrap();
    assert!(reopened.txs.input.cold_end() > 2048);
    assert_stats_and_edges(&reopened, &exp_stats, &exp_edges);
    assert_index_windows_match(&reopened, &heights, &exp_edges);
    drop(reopened);

    // 2. Positive Schema 31->32 migration across multiple checkpoints + post-migration roll.
    let dir_mig = tmp_dir("multi-cp-mig");
    let (mut mig_h, mut mig_st, mut mig_ed) = seed_store(&dir_mig, 40, 64, None);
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
        set_targets(&s, 4096, 4096);
        let (h2, st2, ed2) = append_blocks(&s, 10, 40);
        mig_h.extend(h2);
        mig_st.extend(st2);
        mig_ed.extend(ed2);
        s.flush_for_shutdown(true).unwrap();
    }
    let final_s = Store::open_tiny(&dir_mig).unwrap();
    assert_stats_and_edges(&final_s, &mig_st, &mig_ed);
    assert_index_windows_match(&final_s, &mig_h, &mig_ed);
}

#[test]
fn corrupt_cold_open_refusals_non_destructive() {
    let dir = tmp_dir("refusals");
    seed_store(&dir, 8, 30, Some((1024, 1024)));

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

    // 2-3. Missing txstat.cold/ or input.cold/ next to RCLM stub refuses.
    for (cold_dir, bak_name, is_txstat) in [
        (TxStat::cold_dir(&dir), "txstat.cold.bak", true),
        (Input::cold_dir(&dir), "input.cold.bak", false),
    ] {
        let bak = dir.join(bak_name);
        std::fs::rename(&cold_dir, &bak).unwrap();
        assert!(if is_txstat {
            TxStat::open(&dir).is_err()
        } else {
            Input::open(&dir).is_err()
        });
        std::fs::rename(&bak, &cold_dir).unwrap();
    }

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

    let ok = Store::open_tiny(&dir).unwrap();
    assert!(ok.txs.txstat.cold_end() > 0 && ok.txs.input.cold_end() > 0);
}

#[test]
fn raw_catalog_reopens_on_compression_io_error_and_sub_threshold_append_retries() {
    let dir = tmp_dir("raw-reopen-retry");
    let (tx_cold, in_cold) = (TxStat::cold_dir(&dir), Input::cold_dir(&dir));
    let (tx_blocker, in_blocker) = (
        tx_cold.join(format!("{}.tmp", seg_file_name(1))),
        in_cold.join(format!("{}.tmp", seg_file_name(1))),
    );
    let (mut exp_stats, mut exp_edges);
    {
        let s = Store::create_tiny(&dir).unwrap();
        set_targets(&s, 512, 1024);
        std::fs::create_dir_all(&tx_blocker).unwrap();
        std::fs::create_dir_all(&in_blocker).unwrap();
        let (_, st, ed) = append_blocks(&s, 3, 25);
        exp_stats = st;
        exp_edges = ed;
        s.txs.flush().unwrap();
        s.txs.sync_class_a_data().unwrap();
        assert_eq!(manifest_raw_count(&tx_cold, TableKind::TxStat).1, 1);
        assert_eq!(manifest_raw_count(&in_cold, TableKind::Input).1, 1);
    }
    std::fs::remove_dir_all(&tx_blocker).unwrap();
    std::fs::remove_dir_all(&in_blocker).unwrap();

    // Open-time recovery compression IO error keeps validated Raw catalogs open & readable.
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

    // Sub-threshold append retries a failed Raw seal even with a 1 MiB roll target.
    let s2 = Store::open_tiny(&dir).unwrap();
    let (tx_b2, in_b2) = (
        tx_cold.join(format!("{}.tmp", seg_file_name(2))),
        in_cold.join(format!("{}.tmp", seg_file_name(2))),
    );
    std::fs::create_dir_all(&tx_b2).unwrap();
    std::fs::create_dir_all(&in_b2).unwrap();
    set_targets(&s2, 512, 1024);
    let (_, st_r, ed_r) = append_blocks(&s2, 3, 25);
    exp_stats.extend(st_r);
    exp_edges.extend(ed_r);
    s2.txs.flush().unwrap();
    assert_eq!(manifest_raw_count(&tx_cold, TableKind::TxStat).1, 1);
    assert_eq!(manifest_raw_count(&in_cold, TableKind::Input).1, 1);

    std::fs::remove_dir_all(&tx_b2).unwrap();
    std::fs::remove_dir_all(&in_b2).unwrap();
    set_targets(&s2, 1024 * 1024, 1024 * 1024);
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
    assert!(tx_cold.join(seg_file_name(2)).is_file() && in_cold.join(seg_file_name(2)).is_file());
    s2.flush_for_shutdown(true).unwrap();
    drop(s2);
    assert_stats_and_edges(&Store::open_tiny(&dir).unwrap(), &exp_stats, &exp_edges);
}

#[test]
fn deferred_pre_publish_roll_does_not_fail_or_latch_settled_append() {
    let dir = tmp_dir("deferred-roll");
    let tx_tail_blocker = TxStat::cold_dir(&dir).join(tail_file_name(1));
    let in_tail_blocker = Input::cold_dir(&dir).join(tail_file_name(1));
    let (mut exp_stats, mut exp_edges);
    {
        let s = Store::create_tiny(&dir).unwrap();
        set_targets(&s, 512, 512);
        std::fs::create_dir_all(&tx_tail_blocker).unwrap();
        std::fs::create_dir_all(&in_tail_blocker).unwrap();
        let (_, st1, ed1) = append_blocks(&s, 4, 25);
        exp_stats = st1;
        exp_edges = ed1;
        let (_, st2, ed2) = append_blocks(&s, 2, 10);
        exp_stats.extend(st2);
        exp_edges.extend(ed2);
        assert_eq!((s.txs.txstat.tail_gen(), s.txs.input.tail_gen()), (0, 0));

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
        assert!(
            s.txs.txstat.tail_gen() >= 1 && s.txs.input.tail_gen() >= 1,
            "runtime append must roll deferred tails before flush_for_shutdown"
        );
        s.flush_for_shutdown(true).unwrap();
        assert!(s.txs.txstat.cold_end() > 0 && s.txs.input.cold_end() > 0);
    }
    assert_stats_and_edges(&Store::open_tiny(&dir).unwrap(), &exp_stats, &exp_edges);
}

#[test]
fn sealed_input_edges_and_write_block_rows_fk_zero_invariants() {
    let dir = tmp_dir("sealed-edges-fk0");
    let exp_edges;
    {
        let s = Store::create_tiny(&dir).unwrap();
        set_targets(&s, 512, 512);
        let (_, _, ed) = append_blocks(&s, 4, 30);
        exp_edges = ed;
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
    // Zero-sum locator change (2,2 -> 0,4) inside a sealed segment: edges(Fk(2))
    // and edges_span(2, 2) must both serve the sealed frame consistently.
    patch_input_loc(&dir, 2, Some(2), 0);
    patch_input_loc(&dir, 3, Some(2), 4);
    let input = Input::open(&dir).unwrap();
    assert_eq!(input.edges(Fk(2)).unwrap(), Some(exp_edges[1].clone()));
    assert_eq!(
        input.edges_span(2, 2).unwrap(),
        vec![Some(exp_edges[1].clone())]
    );
}

#[test]
fn flush_during_unsettled_tail_filling_append_does_not_latch_class_a() {
    let dir = tmp_dir("flush-unsettled");
    let s = Store::create_tiny(&dir).unwrap();
    append_blocks(&s, 1, 10);
    s.txs.flush().unwrap();
    let settled_before = s.txs.settled_count();
    assert_eq!(settled_before, 10);

    set_targets(&s, 64, 64);
    let extra_stats: Vec<TxStatRow> = (11..=30).map(make_stat).collect();
    s.txs
        .txstat
        .append_batch(settled_before, &extra_stats)
        .unwrap();
    let extra_edges: Vec<Vec<InputEdge>> = (11..=30).map(|_| vec![InputEdge::coinbase()]).collect();
    s.txs.input.append_staged(&extra_edges).unwrap();
    s.txs.input.publish_staged().unwrap();
    assert!(s.txs.txstat.count() > settled_before && s.txs.input.count() > settled_before);

    s.txs.flush().unwrap();
    s.txs.sync_class_a_data().unwrap();
    assert_eq!((s.txs.txstat.tail_gen(), s.txs.input.tail_gen()), (0, 0));
}

#[cfg(debug_assertions)]
#[test]
fn txstat_raw_stamp_sync_failure_latches_direct_retries() {
    let dir = tmp_dir("raw-stamp-sync-latch");
    let s = Store::create_tiny(&dir).unwrap();
    set_targets(&s, 512, 1024 * 1024);

    // 1. Seal segment 1 (rows 1..=80) cleanly so we can verify Sealed fast path stays unaffected.
    let items: Vec<_> = (1..=160u64).map(|i| make_tx(i, None)).collect();
    let stats: Vec<_> = (1..=160u64).map(make_stat).collect();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[..80], false, &stats[..80])
        .unwrap();
    s.txs.finish_pending_cold_seals().unwrap();
    assert_eq!(s.txs.txstat.cold_end(), 80);

    // 2. Block segment 2 sealing, leave fk=100 unstamped in tail 1, then roll tail 1 -> ColdSeg::Raw.
    let tx_cold = TxStat::cold_dir(&dir);
    std::fs::create_dir_all(tx_cold.join(format!("{}.tmp", seg_file_name(2)))).unwrap();
    let tail1 = s.txs.txstat.active_tail();
    let tail1_fd = tail1.file().read_fd();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[80..110], false, &stats[80..110])
        .unwrap();
    tail1
        .file()
        .write_at_pwrite(TXSTAT_BODY_HEADER + 19 * 8, &[0u8; 8])
        .unwrap();
    s.txs
        .put_full_batch_indexed_with_txstat(&items[110..160], false, &stats[110..160])
        .unwrap();
    assert_eq!(s.txs.txstat.cold_end(), 160);
    assert_eq!(s.txs.txstat.get_cell(Fk(100)).unwrap(), [0u8; 8]);

    // 3. Fail `sync_data_only` after `write_at_pwrite` lands the Raw cell bytes.
    rbitcoin_store::io_handle::arm_fail_sync(tail1_fd, 1);
    let err = s.txs.txstat.write_row(Fk(100), &stats[99]).unwrap_err();
    assert!(matches!(err, StoreError::Io { .. }));

    // Direct retries on the Raw segment MUST still refuse even though the written cell matches.
    assert!(matches!(
        s.txs.txstat.write_row(Fk(100), &stats[99]),
        Err(StoreError::Io { .. })
    ));
    assert!(matches!(
        s.txs.txstat.write_block_rows(Fk(2), 100, &stats[99..102]),
        Err(StoreError::Io { .. })
    ));

    // Immutable Sealed segment idempotent write_row remains unaffected.
    s.txs.txstat.write_row(Fk(2), &stats[1]).unwrap();
}
