use rbitcoin_primitives::Fk;
use rbitcoin_query::stamp::*;
use rbitcoin_query::IdMap;
use rbitcoin_query::{CreatePin, InFlight, U64Map};
use std::sync::Arc;

fn tmp_store() -> (rbitcoin_query::testutil::TempDir, rbitcoin_query::Query) {
    rbitcoin_query::testutil::tiny_query_labeled("stamp")
}

fn pin(id: u64) -> CreatePin {
    use rbitcoin_store::{OutputRecord, TxRecord};
    let mut txid = [0u8; 32];
    txid[..8].copy_from_slice(&id.to_le_bytes());
    rbitcoin_query::CreatePinInner::records(
        TxRecord {
            txid,
            version: 1,
            locktime: 0,
            input_count: 1,
            output_count: 1,
        },
        vec![OutputRecord::unspent(1, vec![0x51])],
    )
}

#[test]
fn skeleton_hit_skips_leftover_head() {
    let (dir, q) = tmp_store();
    let mut txid = [0u8; 32];
    txid[0] = 0x11;
    let mut ids = IdMap::default();
    ids.insert(txid, (Fk(7), (10, 20)));
    let mut spent = U64Map::default();
    spent.insert(7, (30, 40));
    let skel = BatchParentIds {
        ids: Arc::new(ids),
        spent: Arc::new(spent),
        n_out: Default::default(),
    };
    let empty = InFlight::new();
    let st =
        stamp_external_parents(q.store(), &[txid], &empty, Some(&skel), q.confirm_stats()).unwrap();
    assert_eq!(st.head_need_n, 0);
    assert_eq!(st.resolved.get(&txid), Some(&Fk(7)));
    assert_eq!(st.idents.get(&7).and_then(|e| e.body), Some((10, 20)));
    assert_eq!(st.idents.get(&7).and_then(|e| e.spent), Some((30, 40)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inflight_hit_without_skeleton() {
    let (dir, q) = tmp_store();
    let p = pin(42);
    let mut inflight = InFlight::new();
    inflight.note_pins([(Fk(42), &p)], Some(1));
    let txid = p.tx().txid;
    let st =
        stamp_external_parents(q.store(), &[txid], &inflight, None, q.confirm_stats()).unwrap();
    assert_eq!(st.head_need_n, 0);
    assert_eq!(st.resolved.get(&txid), Some(&Fk(42)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn null_txid_is_skipped() {
    let (dir, q) = tmp_store();
    let empty = InFlight::new();
    let st =
        stamp_external_parents(q.store(), &[[0u8; 32]], &empty, None, q.confirm_stats()).unwrap();
    assert!(st.resolved.is_empty());
    assert_eq!(st.head_need_n, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// IBD skeleton miss + InFlight pin + loc on disk: load does not loc-by-fk.
/// Spent stays unset for write TLS / `CreatePin::set_loc` (mainnet 133433).
#[test]
fn inflight_hit_skeleton_miss_leaves_spent_unset_despite_disk_loc() {
    let (dir, q) = tmp_store();
    let p = pin(1);
    let txid = p.tx().txid;
    let fks = q
        .store
        .txs
        .put_full_batch_indexed(
            &[(
                p.tx().clone(),
                vec![rbitcoin_store::InputRecord::coinbase(
                    u32::MAX,
                    vec![0x01],
                    vec![],
                )],
                (0..p.n_out() as u32)
                    .filter_map(|v| p.out_record(v))
                    .collect(),
            )],
            true,
        )
        .unwrap();
    assert_eq!(fks[0], Fk(1));
    assert!(q.store.txs.spent_range(Fk(1)).expect("spent range").1 > 0);
    let mut inflight = InFlight::new();
    inflight.note_pins([(Fk(1), &p)], Some(1));
    let skel = BatchParentIds::default();
    let st = stamp_external_parents(
        q.store(),
        &[txid],
        &inflight,
        Some(&skel),
        q.confirm_stats(),
    )
    .unwrap();
    assert_eq!(st.head_need_n, 0);
    assert_eq!(st.resolved.get(&txid), Some(&Fk(1)));
    let ident = st.idents.get(&1).expect("inflight ident");
    assert!(ident.pin.is_some(), "inflight pin is kept");
    assert_eq!(ident.spent, None, "IBD stamp must not loc-by-fk");
    assert_eq!(ident.body, None);
    assert_eq!(ident.n_out, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inflight_hit_uses_pin_loc_without_disk() {
    let (dir, q) = tmp_store();
    let p = pin(1);
    let txid = p.tx().txid;
    let fks = q
        .store
        .txs
        .put_full_batch_indexed(
            &[(
                p.tx().clone(),
                vec![rbitcoin_store::InputRecord::coinbase(
                    u32::MAX,
                    vec![0x01],
                    vec![],
                )],
                (0..p.n_out() as u32)
                    .filter_map(|v| p.out_record(v))
                    .collect(),
            )],
            true,
        )
        .unwrap();
    assert_eq!(fks[0], Fk(1));
    let pair = q
        .store
        .txs
        .create_loc_range_batch(&[Fk(1)])
        .unwrap()
        .into_iter()
        .next()
        .flatten()
        .expect("loc after append");
    p.set_loc(pair);
    q.store.txs.create_loc_truncate_to_count(0).unwrap();
    let mut inflight = InFlight::new();
    inflight.note_pins([(Fk(1), &p)], Some(1));
    let skel = BatchParentIds::default();
    let st = stamp_external_parents(
        q.store(),
        &[txid],
        &inflight,
        Some(&skel),
        q.confirm_stats(),
    )
    .expect("pin loc must bind without disk loc");
    let ident = st.idents.get(&1).expect("inflight ident");
    assert_eq!(ident.spent, Some(pair.spent));
    assert_eq!(ident.body, Some(pair.txout));
    assert_eq!(ident.n_out, Some(pair.n_out));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inflight_hit_skeleton_miss_body_without_loc_count_leaves_spent_unset() {
    let (dir, q) = tmp_store();
    let p = pin(1);
    let txid = p.tx().txid;
    let fks = q
        .store
        .txs
        .put_full_batch_indexed(
            &[(
                p.tx().clone(),
                vec![rbitcoin_store::InputRecord::coinbase(
                    u32::MAX,
                    vec![0x01],
                    vec![],
                )],
                (0..p.n_out() as u32)
                    .filter_map(|v| p.out_record(v))
                    .collect(),
            )],
            true,
        )
        .unwrap();
    assert_eq!(fks[0], Fk(1));
    assert!(q.store.txs.count() >= 1);
    q.store.txs.create_loc_truncate_to_count(0).unwrap();
    assert!(q.store.tx_create_loc_count() < 1);
    let mut inflight = InFlight::new();
    inflight.note_pins([(Fk(1), &p)], Some(1));
    let skel = BatchParentIds::default();
    let st = stamp_external_parents(
        q.store(),
        &[txid],
        &inflight,
        Some(&skel),
        q.confirm_stats(),
    )
    .expect("body HWM without loc count is same-wave hole, not Corrupt");
    let ident = st.idents.get(&1).expect("inflight ident");
    assert!(ident.pin.is_some());
    assert_eq!(ident.spent, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inflight_hit_skeleton_miss_without_loc_leaves_spent_unset() {
    let (dir, q) = tmp_store();
    let p = pin(42);
    let mut inflight = InFlight::new();
    inflight.note_pins([(Fk(42), &p)], Some(1));
    let txid = p.tx().txid;
    let skel = BatchParentIds::default();
    let st = stamp_external_parents(
        q.store(),
        &[txid],
        &inflight,
        Some(&skel),
        q.confirm_stats(),
    )
    .unwrap();
    let ident = st.idents.get(&42).expect("inflight ident");
    assert!(ident.pin.is_some());
    assert_eq!(ident.spent, None);
    assert_eq!(ident.body, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inflight_hit_adopts_skeleton_loc() {
    let (dir, q) = tmp_store();
    let p = pin(42);
    let mut inflight = InFlight::new();
    inflight.note_pins([(Fk(42), &p)], Some(1));
    let txid = p.tx().txid;
    let mut ids = IdMap::default();
    ids.insert(txid, (Fk(42), (10, 20)));
    let mut spent = U64Map::default();
    spent.insert(42, (30, 40));
    let mut n_out = U64Map::default();
    n_out.insert(42, 1);
    let skel = BatchParentIds {
        ids: Arc::new(ids),
        spent: Arc::new(spent),
        n_out: Arc::new(n_out),
    };
    let st = stamp_external_parents(
        q.store(),
        &[txid],
        &inflight,
        Some(&skel),
        q.confirm_stats(),
    )
    .unwrap();
    assert_eq!(st.resolved.get(&txid), Some(&Fk(42)));
    let ident = st.idents.get(&42).expect("inflight ident");
    assert!(ident.pin.is_some(), "inflight pin is kept");
    assert_eq!(ident.body, Some((10, 20)));
    assert_eq!(ident.spent, Some((30, 40)));
    assert_eq!(ident.n_out, Some(1));
    let _ = std::fs::remove_dir_all(&dir);
}

/// IBD: a key in neither in-flight nor the skeleton is read from `tx.head`.
/// One it holds binds with the ranges `tx.head` gives and is named in
/// `from_head`. A key it does not hold is still `parent create_fk
/// unresolved`, even beside one that binds.
#[test]
fn skeleton_miss_binds_only_what_tx_head_holds() {
    use bitcoin::hashes::Hash;
    use rbitcoin_consensus::{ChainParams, Milestone};
    use rbitcoin_primitives::Height;
    let (dir, q) = tmp_store();
    let params = ChainParams::regtest();
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    rbitcoin_query::accept_and_connect_block(
        &q,
        &params,
        Height::GENESIS,
        &genesis,
        Milestone::NONE,
    )
    .unwrap();
    let b1 =
        rbitcoin_consensus::mine_empty_regtest(genesis.block_hash(), genesis.header.time + 600, 1);
    rbitcoin_query::accept_and_connect_block(&q, &params, Height(1), &b1, Milestone::NONE).unwrap();
    let on_disk = b1.txdata[0].compute_txid().to_byte_array();
    let (fk, pair) = q.store().get_fk_by_txid_batch(&[on_disk]).unwrap()[0]
        .1
        .expect("block 1's coinbase is in tx.head");
    let skel = BatchParentIds::default();
    let empty = InFlight::new();

    let st = stamp_external_parents(
        q.store(),
        &[on_disk],
        &empty,
        Some(&skel),
        q.confirm_stats(),
    )
    .unwrap();
    assert_eq!(st.resolved.get(&on_disk), Some(&fk));
    assert_eq!(st.from_head, vec![on_disk]);
    let ident = st.idents.get(&fk.get().unwrap()).expect("ident");
    assert_eq!(
        (ident.body, ident.spent, ident.n_out),
        (Some(pair.txout), Some(pair.spent), Some(pair.n_out))
    );

    let mut missing = [0u8; 32];
    missing[0] = 0x22;
    let err = stamp_external_parents(
        q.store(),
        &[on_disk, missing],
        &empty,
        Some(&skel),
        q.confirm_stats(),
    )
    .unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("parent create_fk unresolved"), "got: {msg}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Loc fill runs when any range is missing. `&&` would skip a body-only hole.
#[test]
fn fill_missing_parent_ranges_fills_a_body_hole() {
    let (dir, q) = tmp_store();
    let p = pin(1);
    let txid = p.tx().txid;
    let fks = q
        .store
        .txs
        .put_full_batch_indexed(
            &[(
                p.tx().clone(),
                vec![rbitcoin_store::InputRecord::coinbase(
                    u32::MAX,
                    vec![0x01],
                    vec![],
                )],
                (0..p.n_out() as u32)
                    .filter_map(|v| p.out_record(v))
                    .collect(),
            )],
            true,
        )
        .unwrap();
    let id = fks[0].get().unwrap();
    let mut idents = U64Map::default();
    let mut ident = rbitcoin_query::ParentIdent::new(txid);
    ident.spent = q.store.txs.spent_range(Fk(id)).ok().map(|r| (r.0, r.1));
    ident.n_out = Some(1);
    idents.insert(id, ident);
    fill_missing_parent_ranges(q.store(), &InFlight::new(), &mut idents).unwrap();
    let got = idents.get(&id).expect("ident");
    assert!(got.body.is_some(), "body hole must be filled from loc");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inflight_hit_with_complete_pin_loc_keeps_pin_loc_without_overwriting_from_skeleton() {
    let (dir, q) = tmp_store();
    let p = pin(42);
    let pair = rbitcoin_store::create_loc::CreateLocPair {
        txout: (100, 200),
        spent: (300, 400),
        n_out: 2,
    };
    p.set_loc(pair);
    let mut inflight = InFlight::new();
    inflight.note_pins([(Fk(42), &p)], Some(1));
    let txid = p.tx().txid;
    let mut ids = IdMap::default();
    ids.insert(txid, (Fk(42), (10, 20)));
    let mut spent = U64Map::default();
    spent.insert(42, (30, 40));
    let mut n_out = U64Map::default();
    n_out.insert(42, 1);
    let skel = BatchParentIds {
        ids: Arc::new(ids),
        spent: Arc::new(spent),
        n_out: Arc::new(n_out),
    };
    let st = stamp_external_parents(
        q.store(),
        &[txid],
        &inflight,
        Some(&skel),
        q.confirm_stats(),
    )
    .unwrap();
    let ident = st.idents.get(&42).expect("ident");
    assert_eq!(ident.body, Some(pair.txout));
    assert_eq!(ident.spent, Some(pair.spent));
    assert_eq!(ident.n_out, Some(pair.n_out));
    let _ = std::fs::remove_dir_all(&dir);
}

fn build_parallel_stamp_fixture() -> (InFlight, BatchParentIds, Vec<[u8; 32]>) {
    let mut inflight = InFlight::new();
    let mut ids = IdMap::default();
    let mut spent = U64Map::default();
    let mut n_out = U64Map::default();
    let mut need = Vec::with_capacity(1_400);

    // 1..=200: in-flight with complete pin loc (must prefer pin loc over skeleton).
    for id in 1u64..=200 {
        let p = pin(id);
        let txid = p.tx().txid;
        p.set_loc(rbitcoin_store::create_loc::CreateLocPair {
            txout: (id * 10, id * 10 + 5),
            spent: (id * 20, id * 20 + 4),
            n_out: 2,
        });
        inflight.note_pins([(Fk(id), &p)], Some(1));
        ids.insert(txid, (Fk(id), (999, 1000)));
        need.push(txid);
    }
    // 201..=400: in-flight without pin loc, adopting skeleton loc.
    for id in 201u64..=400 {
        let p = pin(id);
        let txid = p.tx().txid;
        inflight.note_pins([(Fk(id), &p)], Some(1));
        ids.insert(txid, (Fk(id), (id * 3, id * 3 + 2)));
        spent.insert(id, (id * 4, id * 4 + 1));
        n_out.insert(id, 1);
        need.push(txid);
    }
    // 401..=600: in-flight without loc and not in skeleton.
    for id in 401u64..=600 {
        let p = pin(id);
        let txid = p.tx().txid;
        inflight.note_pins([(Fk(id), &p)], Some(1));
        need.push(txid);
    }
    // Null txids interleaved.
    need.resize(need.len() + 20, [0u8; 32]);
    // 601..=1250: skeleton-only hits (triggers parallel skeleton probe too).
    for id in 601u64..=1250 {
        let mut txid = [0u8; 32];
        txid[..8].copy_from_slice(&id.to_le_bytes());
        txid[31] = 0x77;
        ids.insert(txid, (Fk(id), (id * 5, id * 5 + 9)));
        spent.insert(id, (id * 6, id * 6 + 3));
        n_out.insert(id, 3);
        need.push(txid);
    }

    let skel = BatchParentIds {
        ids: Arc::new(ids),
        spent: Arc::new(spent),
        n_out: Arc::new(n_out),
    };
    (inflight, skel, need)
}

fn assert_ident_loc(
    st: &ExternalParentStamp,
    id: u64,
    has_pin: bool,
    body: Option<(u64, u64)>,
    spent: Option<(u64, u64)>,
    n_out: Option<u32>,
) {
    let ident = st.idents.get(&id).expect("stamped ident");
    assert_eq!(ident.pin.is_some(), has_pin);
    assert_eq!(ident.body, body);
    assert_eq!(ident.spent, spent);
    assert_eq!(ident.n_out, n_out);
}

#[test]
fn stamp_external_parents_parallel_inflight_and_skeleton_parity() {
    assert_eq!(stamp_parallel_chunks(0, 5), 1);
    assert_eq!(stamp_parallel_chunks(511, 5), 1);
    assert_eq!(stamp_parallel_chunks(512, 5), 2);
    assert_eq!(stamp_parallel_chunks(2048, 5), 5);
    assert_eq!(stamp_parallel_chunks(2048, 1), 1);

    let (dir, q) = tmp_store();
    let (inflight, skel, need) = build_parallel_stamp_fixture();
    let st = stamp_external_parents(q.store(), &need, &inflight, Some(&skel), q.confirm_stats())
        .expect("parallel stamp");

    assert_eq!(st.head_need_n, 0);
    assert_eq!(st.resolved.len(), 1_250);
    assert_eq!(st.pin_txid_n, 650);
    for id in 1u64..=200 {
        assert_ident_loc(
            &st,
            id,
            true,
            Some((id * 10, id * 10 + 5)),
            Some((id * 20, id * 20 + 4)),
            Some(2),
        );
    }
    for id in 201u64..=400 {
        assert_ident_loc(
            &st,
            id,
            true,
            Some((id * 3, id * 3 + 2)),
            Some((id * 4, id * 4 + 1)),
            Some(1),
        );
    }
    for id in 401u64..=600 {
        assert_ident_loc(&st, id, true, None, None, None);
    }
    for id in 601u64..=1250 {
        assert_ident_loc(
            &st,
            id,
            false,
            Some((id * 5, id * 5 + 9)),
            Some((id * 6, id * 6 + 3)),
            Some(3),
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
